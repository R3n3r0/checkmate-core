# Plugin

Ogni capacità di checkmate è un plugin: un programma che dichiara un
**manifest** (nome, porte tipizzate, schema della config, forma dei risultati)
e implementa **Execute** (config e dati in ingresso → dati sulle porte
d'uscita). I plugin si compongono in workflow. Il riferimento normativo è
`plugincontract/contract.go`.

Come scrivere, provare, impacchettare e installare un plugin:
**[docs/plugin-dev/](plugin-dev/README.md)**.

```sh
go run ./cmd/plugin-new -name my-check -category scan -findings   # scheletro con test
```

## In breve

| Argomento | Dove |
|---|---|
| Primo plugin in dieci minuti | [01-quickstart.md](plugin-dev/01-quickstart.md) |
| Manifest, porte, `Input`/`Output`, UI, iterazioni (`Items`, `Collects`) | [02-contract.md](plugin-dev/02-contract.md) |
| Finding: identità, gravità, ciclo di vita, kind in uso | [03-findings.md](plugin-dev/03-findings.md) |
| Runtime subprocess e `.so`, protocollo stdio, limiti, riavvii, timeout | [04-runtimes.md](plugin-dev/04-runtimes.md) |
| Sandbox: rootfs, utente, namespace, seccomp, rlimit, cgroup, ambiente, netguard | [05-sandbox.md](plugin-dev/05-sandbox.md) |
| Test | [06-testing.md](plugin-dev/06-testing.md) |
| Build, firma, fiducia, upload, `install-repo`, versioni | [07-packaging.md](plugin-dev/07-packaging.md) |
| Buone pratiche | [08-best-practices.md](plugin-dev/08-best-practices.md) |
| Plugin in Python o altri linguaggi | [09-non-go.md](plugin-dev/09-non-go.md) |

I punti che contano di più:

- **Due runtime.** Il subprocess (default) è un eseguibile separato che parla
  JSON su stdio: stdout è del protocollo, i log vanno su stderr. Il `.so`
  gira nel processo dell'host senza isolamento e richiede `trust=trusted` e
  una firma valida.
- **Sandbox.** Un plugin non fidato installato via API gira in un rootfs: in
  chroot, come `nobody`, senza capability, con seccomp e rlimit, e con
  l'ambiente filtrato (`PLUGIN_ENV_ALLOW` per i segreti). Per un binario
  statico basta `make rootfs NAME=base`.
- **Dipendenze di sistema.** Un plugin che dichiara `Requires` (es. `nmap`)
  gira solo in un rootfs che le contiene: `make rootfs NAME=nmap-scan CMDS=nmap`.
  Nulla viene installato sull'host.
- **Effetti.** Il manifest dichiara in `Effects` cosa fa il plugin fuori dal
  suo processo (`net:public`, `net:private`, `intrusive`, `reads:all-data`,
  `writes:external`, `secrets`, `none`): senza dichiarazione vale
  `net:public` + `net:private` + `intrusive`. I plugin con `reads:all-data`
  sono quelli che chi lavora per team non lancia. Semantica in
  [02-contract.md](plugin-dev/02-contract.md#effetti).
- **Installazione.** Upload del binario (`POST /api/plugins/install`), build
  da un repository `https://` (`POST /api/plugins/install-repo`, sempre
  `untrusted`), o in sviluppo un file in `PLUGIN_DIR`. Con `ADMIN_TOKEN`
  impostato installare e disinstallare richiede quel token.
- **Rete.** Le chiamate verso destinazioni scelte dall'utente passano da
  `plugins/netguard`, che blocca metadata cloud e link-local.

## Plugin inclusi

Le schede dei singoli plugin sono in [docs/plugins/](plugins/).

| Plugin | Categoria | Cosa fa |
|---|---|---|
| `port-scan` | scan | TCP connect su intervalli e insiemi (`top20`, `top100`, `web`, `db`), in parallelo, con ritentativi, attraverso netguard. Limiti: `concurrency` ≤ 1024, `retries` ≤ 5, `timeout_ms` ≤ 30000. Emette finding `open-port` |
| `nmap-scan` | scan | nmap `-sT` con rilevamento di servizio e versione, CPE e OS. Richiede nmap nel rootfs. Bersaglio di al massimo 65536 indirizzi (IPv4 /16, IPv6 /112), output ≤ 64 MiB. Il rilevamento dell'OS vuole root (`PLUGIN_UID=0`). Emette finding `open-port` con prodotto, versione e CPE |
| `tls-check` | scan | Certificato (scadenza, catena, nome, chiavi RSA < 2048, firme SHA-1), versione e cipher negoziati, TLS 1.0/1.1 accettati. Finding `tls-certificate`/`tls-protocol`. [Scheda](plugins/tls-check.md) |
| `tls-deep` | scan | Esame TLS completo su tutti gli A/AAAA (≤ 16): cipher suite accettate per versione da SSLv3 a TLS 1.3 con ClientHello scritti a mano (anche EXPORT, NULL, anon, RC4, DES) e ordine del server, JARM (riscrittura di jarm.py, BSD-3), revoca CRL-first con OCSP solo in mancanza, SSLBL di abuse.ch facoltativa. STARTTLS per SMTP, IMAP, POP3, FTP, LDAP e PostgreSQL. `max_handshakes` ≤ 400 per indirizzo; enumerazione parziale = niente findings. Finding `tls-cipher`, `tls-protocol`, `tls-revocation`, `threat-intel`. [Scheda](plugins/tls-deep.md) |
| `http-headers` | webappscan | HSTS, CSP, X-Frame-Options/frame-ancestors, nosniff, Referrer-Policy, Permissions-Policy, flag dei cookie, versioni in Server/X-Powered-By, redirect a https. Finding `http-header`. [Scheda](plugins/http-headers.md) |
| `http-exposure` | webappscan | Risorse sensibili esposte sotto una URL (`.git`, `.env`, backup e dump SQL, server-status, phpinfo, actuator, pprof, OpenAPI, metriche, security.txt, robots.txt). Solo GET/HEAD, firma del contenuto e baseline contro i soft-404, ≤ 64 KiB per risposta, `concurrency` ≤ 10. Finding `http-exposure`. [Scheda](plugins/http-exposure.md) |
| `content-discovery` | webappscan | Ricerca a dizionario alla dirbuster di directory e file non collegati (pannelli, backup, configurazioni, repository, log, API, upload): circa 330 voci curate con categoria, `words` ed `extensions` in più, ricorsione ≤ 3 livelli. Calibrazione contro i soft-404 per directory ed estensione, `rate_limit` ≤ 100/s, si ferma su 429 e challenge dei WAF; ingresso `known` (web-crawl) per segnalare solo ciò che il sito non collega. Finding `content-discovery`. [Scheda](plugins/content-discovery.md) |
| `nuclei-scan` | webappscan | Template di nuclei contro una URL o un host: CVE, esposizioni, configurazioni errate. Richiede nuclei e i template (`/usr/share/nuclei-templates`) nel rootfs. Opzioni tipizzate (gravità, tag, id, directory dei template), `rate_limit` ≤ 500, `concurrency` ≤ 50, `timeout_ms` ≤ 540000, JSONL ≤ 32 MiB. Sempre esclusi OAST, protocolli code/headless/javascript/file, fuzzing, DoS, login e brute force. Finding `web-vuln` e `cve` (per `kev-check` ed `epss-score`). [Scheda](plugins/nuclei-scan.md) |
| `web-misconfig` | webappscan | Configurazione di un sito: CORS che riflette l'Origin o accetta `null`, wildcard con credenziali, metodi pericolosi in `Allow` e TRACE attivo (mai PUT né DELETE), directory listing sulla URL e su 8 directory comuni, security.txt assente o scaduto, pagine di errore con stack trace o versioni. Una quindicina di GET/OPTIONS/TRACE, ≤ 64 KiB per risposta, redirect solo con `follow_redirects` (≤ 3, stessa origine). Finding `web-misconfig`. [Scheda](plugins/web-misconfig.md) |
| `web-crawl` | webappscan | Crawler senza JavaScript confinato allo stesso host: robots.txt (rispettato e usato come fonte di percorsi, 5xx = divieto), sitemap e sitemap index anche gzip, link, form (mai inviati) e script; Wayback CDX facoltativo (spento di default, ≤ 20 richieste/min). Solo GET, niente URL di logout/delete/unsubscribe, percorsi con id/UUID/hash raggruppati in modelli (`per_template` ≤ 200), `max_pages` ≤ 1000, stop a 429/503. Una pagina per giro sulla porta `page` (Items); uscite `pages`, `scripts`, `forms`, `endpoints`, `count`. Nessun finding. [Scheda](plugins/web-crawl.md) |
| `web-fingerprint` | webappscan | Tecnologie di un sito (server, linguaggi, framework, CMS, librerie JS, CDN e WAF) da header, nomi dei cookie, meta, HTML, URL e intestazione degli script, mmh3 della favicon, con confidenza; tabella di firme propria (niente dati GPL di Wappalyzer). Uscita `services` con CPE 2.3 nella forma di banner-grab per `cve-lookup` → kev/epss; fine del supporto con `plugins/eol` (endoflife.date v1, cache e tabella embedded, `eol_offline`). Finding `web-technology` ed `eol-software` (mai senza versione; high oltre un anno). [Scheda](plugins/web-fingerprint.md) |
| `web-screenshot` | webappscan | Immagini delle pagine con Chromium headless (chrome-headless-shell nel rootfs opzionale, immagine Docker con `WEB_SCREENSHOT=1`, `PLUGIN_MEMORY_MB` ≥ 1536): tutto il traffico del browser nel proxy netguard (senza proxy non parte), DevTools su pipe, nessuna risoluzione DNS propria, un browser context per URL, richieste non http(s) e oltre `max_requests` bloccate, autenticazione dei siti sempre rifiutata. Galleria nella console (UI `gallery`), righe con stato, titolo, URL finale e sha256; `max_urls` ≤ 50. Una vista: nessun finding. [Scheda](plugins/web-screenshot.md) |
| `js-secrets` | webappscan | Segreti nel JavaScript pubblico: pagina e script inline, script dello stesso sito e dei CDN in allowlist, source map dichiarate (anche inline) o indovinate; una trentina di regole sui formati dei token con ID gitleaks/Betterleaks, entropia solo come filtro, JWT `service_role` di Supabase critical. Valori sempre mascherati (`plugins/secretmask`), chiave `<regola>/<impronta>`, nessuna verifica delle credenziali. Limiti su script (≤ 200), byte (≤ 64 MiB) e mappe. Uscite `endpoints` e `hosts` (dello stesso dominio o interni). Finding `js-secret` e `source-map`. [Scheda](plugins/js-secrets.md) |
| `auth-surface` | webappscan | Pagine di login e pannelli di amministrazione: 220 percorsi da un catalogo incorporato (circa 120 prodotti con firma su title, corpo o header, da SecLists e nuclei-templates, MIT) più `paths` e le pagine a monte. Igiene del login senza autenticarsi (http, credenziali in GET, token anti-CSRF, indizi di SSO, MFA, captcha e rate limit) e JWT di cookie, pagine e `token_env` decodificati senza verifica (alg none, HS*, exp, validità, claim sensibili; mai il valore). Solo GET, redirect ≤ 3 sulla stessa origine, ≤ 64 KiB per risposta, `concurrency` ≤ 10. Finding `auth-surface` e `jwt`. [Scheda](plugins/auth-surface.md) |
| `oidc-audit` | webappscan | Identity provider dai documenti pubblici: Discovery OIDC o metadata RFC 8414, JWKS e metadata SAML facoltativi. alg none o HS* per l'id_token, implicit e password grant, PKCE assente o solo plain, endpoint http, issuer diverso (con i segnaposto dei tenant), RFC 9207, chiavi RSA < 2048 bit, chiavi private o simmetriche pubblicate (mai il valore), kid ripetuti, certificati SAML deboli o scaduti. Solo GET, ≤ 1 MiB per documento, jwks_uri via netguard; non registra client. Finding `oauth-config`. [Scheda](plugins/oidc-audit.md) |
| `api-surface` | webappscan | Specifiche OpenAPI 3 e Swagger 2 (percorsi noti o `spec_url` sullo stesso host, JSON o YAML, ≤ 8 MiB, `$ref` mai risolti), endpoint GraphQL con introspection ridotta e IDE, Swagger UI e ReDoc. Operazioni senza sicurezza, server in http, di staging o interni (mai contattati). Probe GET/HEAD opt-in sulle sole operazioni senza parametri, ≤ 100. Operazioni, relazioni per il grafo e finding `api-exposure`. [Scheda](plugins/api-surface.md) |
| `zap-baseline` | webappscan | DAST passivo con OWASP ZAP 2.17 (Automation Framework, `-cmd -silent -notel`): spider tradizionale (≤ 5 minuti, profondità ≤ 10, niente invio di moduli), attesa della scansione passiva (≤ 5 minuti), import facoltativo di una specifica OpenAPI (`spec_url` o porta `spec` da api-surface) ridotta alle sole operazioni GET e HEAD. Niente active scan, AJAX spider, OAST né fuzzer (add-on tolti dall'immagine). Richiede java e ZAP nel rootfs (immagine con `ZAP=1`, PLUGIN_MEMORY_MB ≥ 2048) e il proxy netguard, obbligatorio: credenziale del proxy e chiave API casuale in un file 0600, mai in argv. Finding `dast-alert` per regola e modello di path. [Scheda](plugins/zap-baseline.md) |
| `dns-mail` | scan | MX, SPF, DMARC, CAA, MTA-STS di un dominio. Finding `dns-mail`. [Scheda](plugins/dns-mail.md) |
| `dns-audit` | scan | Nameserver autoritativi di un dominio: AXFR concesso (solo conteggio e 5 nomi d'esempio), DNSSEC (DS, DNSKEY, firme RRSIG scadute o in scadenza), resolver ricorsivo aperto, wildcard, lame delegation, NS unico o nella stessa /24. Query via netguard, `axfr_max_records` ≤ 1000000, `timeout_ms` ≤ 120000. Finding `dns-audit`. [Scheda](plugins/dns-audit.md) |
| `rdap-domain` | scan | Registrazione di un dominio via RDAP (bootstrap IANA in cache per 24 ore): registrar, creazione e scadenza, stati EPP, nameserver, DNSSEC. Risposte ≤ 1 MiB, `timeout_ms` ≤ 120000. Finding `domain`. [Scheda](plugins/rdap-domain.md) |
| `ssh-audit` | scan | Banner e KEXINIT SSH senza autenticarsi: kex, chiave host, cifrari e MAC offerti. Finding per algoritmi deboli, SSH-1 e Terrapin. [Scheda](plugins/ssh-audit.md) |
| `smb-audit` | scan | SMB senza credenziali: NEGOTIATE SMB1 e SMB2/3 e NTLMSSP CHALLENGE anonimo (mai un AUTHENTICATE con credenziali), su 445 o 139 (scelta da port-scan). SMBv1, firma non obbligatoria, cifratura assente; nome NetBIOS, dominio, FQDN e build, con le release di Windows fuori supporto da endoflife.date (tabella embedded se non risponde). Sessione nulla solo su IPC$ e solo con `null_session`. Al massimo tre connessioni in sequenza, `delay_ms` fra l'una e l'altra. Finding `smb` e `os-eol`, uscita `hosts`. [Scheda](plugins/smb-audit.md) |
| `remote-access-audit` | scan | RDP, VNC, Telnet e X11 con il solo handshake, senza login: X.224 con tre richieste di protocollo (sicurezza standard, NLA), certificato TLS e NTLM via CredSSP; tipi di sicurezza RFB; banner e opzioni IAC (rifiutate); connection setup X11 senza autorizzazione. Solo le porte aperte se arriva port-scan. Finding `remote-access`. [Scheda](plugins/remote-access-audit.md) |
| `ad-ldap-audit` | scan | Active Directory via LDAP in sola lettura: rootDSE e ricerca anonima senza credenziali; con un account e solo su LDAPS/StartTLS con certificato verificato (bind in chiaro rifiutato) password policy e PSO leggibili (illeggibili = sconosciute), età di krbtgt, MachineAccountQuota, account stantii, senza preautenticazione, con delega non vincolata, SPN o password non obbligatoria, membri dei gruppi privilegiati riconosciuti dal SID, computer e sole scadenze di LAPS (password di LAPS e gMSA vietate in codice). Niente Kerberoasting né AS-REP. Paginazione con `max_entries` ≤ 500000, `aggregate_accounts` per il GDPR. Finding `identity` e `os-eol`, uscite `computers` e `identities`. [Scheda](plugins/ad-ldap-audit.md) |
| `lan-discovery` | scan | Dispositivi del segmento L2 dello scanner con NBNS NBSTAT, mDNS/DNS-SD, SSDP (con il descrittore UPnP, scaricato solo dall'IP che ha risposto, ≤ 256 KiB) e WS-Discovery, tutti in unicast su IPv4, al massimo 1024 indirizzi (reti fino a /22), `rate` ≤ 1000 datagrammi/s. Con `passive` ascolta per `passive_seconds` (≤ 900) le query LLMNR, NBT-NS e mDNS degli host in scope, senza mai rispondere; la porta 137 richiede `CAP_NET_BIND_SERVICE` concessa al plugin (`Capabilities` nel manifest). Nomi degli utenti collegati (suffisso NetBIOS 0x03) mai letti. Uscite `devices` (tipo stimato), `hosts`, `services`. Finding `lan-service`. [Scheda](plugins/lan-discovery.md) |
| `printer-bmc-audit` | scan | BMC e stampanti senza login: IPMI Get Channel Authentication Capabilities e Get Channel Cipher Suites fuori sessione (IPMI 1.5, login anonimo, cipher 0 annunciata, esposizione RAKP dedotta: mai RAKP né login con cipher 0), service root Redfish e collezione Systems senza credenziali, IPP Get-Printer-Attributes, porta raw 9100 (PJL INFO ID solo con `pjl_info_id`). Un controllo alla volta con `delay_ms`. Uscite `devices` e `services` per cve-lookup. Finding `bmc` e `printer`. [Scheda](plugins/printer-bmc-audit.md) |
| `ot-identify` | scan | Servizi OT/ICS esposti su un host (Modbus, S7, EtherNet/IP, DNP3, IEC-104, OPC UA, Fox, CODESYS, PCWorx, FINS, SRTP, HART-IP, ProConOS, Crimson, MELSEC). Default fragile: sola connessione TCP chiusa senza scrivere, una alla volta con `delay_ms` ≥ 200. Identificazione (Modbus FC 43/14, S7 SZL 0x0011/0x001C, EtherNet/IP ListIdentity) solo per i bersagli in `identify_targets` (reti ≤ /24) e dentro la finestra concordata `window`, obbligatoria; mai sonde DNP3 o IEC-104. Uscite `devices` e `services`. Finding `ot-service`, high su IP pubblico. [Scheda](plugins/ot-identify.md) |
| `db-exposure` | scan | Accesso senza autenticazione a Redis, Memcached, Elasticsearch/OpenSearch, MongoDB, CouchDB, etcd, API di Docker e kubelet, con comandi di sola lettura e protocolli implementati nel plugin. `timeout_ms` ≤ 60000 per sonda, 2 minuti in tutto. Finding `db-exposure`. [Scheda](plugins/db-exposure.md) |
| `cloudnative-exposure` | scan | Pannelli e API cloud-native esposti, con sole GET e un catalogo incorporato di firme: API server di Kubernetes anonimo, Dashboard (login saltabile), Headlamp, registry con `_catalog` aperto, Vault non inizializzato, Consul senza ACL o con script check, Prometheus, Alertmanager, Grafana anonimo, Argo CD anonimo, Rancher, MinIO, Jaeger, Kiali anonymous, Traefik, admin di Envoy, Ray. Mai credenziali, al massimo 50 nomi riportati, `timeout_ms` ≤ 30000 per richiesta. Finding `cloudnative-exposure`. [Scheda](plugins/cloudnative-exposure.md) |
| `k8s-audit` | scan | Audit in sola lettura di un cluster Kubernetes con un token statico o un kubeconfig senza exec: securityContext dei workload (privileged, host namespace, hostPath, capability, root, seccomp, limiti, tag mutabili, segreti in chiaro nelle variabili), PSA e NetworkPolicy dei namespace, RBAC (cluster-admin, anonimi, jolly, lettura dei secrets, verbi di escalation), LoadBalancer senza restrizioni, Ingress senza TLS. Solo GET paginate, **mai** secrets né configmap, ≤ 50000 oggetti per risorsa. Immagini come Items sulla porta `image`, `endpoints`, `nodes` e `relations` per il grafo. Un 403 su una risorsa necessaria toglie l'uscita findings. Finding `k8s-misconfig`. [Scheda](plugins/k8s-audit.md) |
| `cspm-check` | scan | Postura CIS di un account AWS (17 controlli: credential report IAM, security group su porte di amministrazione, EBS, snapshot pubblici, flow log, IMDSv1, RDS, CloudTrail, blocco pubblico S3) o Azure (6: NSG, storage, SQL) con credenziali di sola lettura, più il modulo `secrets.*` (rotazione e uso dei segreti, policy pubbliche, rotazione KMS, purge protection e rete dei Key Vault): mai GetSecretValue né Decrypt. Firma SigV4 e OAuth2 nel plugin, host fissi, backoff sul throttling. Uscite `exposed` (IP e porte da confermare con port-scan) e `relations`. Finding `cloud-misconfig` e `secrets-posture`. [Scheda](plugins/cspm-check.md) |
| `smtp-check` | scan | Banner ed estensioni EHLO, STARTTLS con versione TLS e scadenza del certificato, AUTH in chiaro, VRFY, test di open relay facoltativo (mai DATA). Finding `smtp`. [Scheda](plugins/smtp-check.md) |
| `ftp-check` | scan | Banner, login anonimo (solo PWD e LIST di al massimo 50 voci, mai download né scritture), AUTH TLS. Finding `ftp`. [Scheda](plugins/ftp-check.md) |
| `snmp-check` | scan | GET di sysDescr.0 e sysName.0 su UDP con al massimo 10 community v1/v2c, codec BER interno, mai SET. Finding `snmp`. [Scheda](plugins/snmp-check.md) |
| `banner-grab` | scan | Banner delle porte TCP (da config, port-scan o nmap-scan) con servizio, prodotto e versione; HEAD / solo sulle porte HTTP. L'uscita `services` va a `cve-lookup` senza nmap. Finding `service-banner`. [Scheda](plugins/banner-grab.md) |
| `ntp-check` | scan | Offset e stratum (mode 3), READVAR (mode 6), monlist (mode 7, una sola richiesta). Finding `ntp`. [Scheda](plugins/ntp-check.md) |
| `cve-lookup` | scan | CVE da NVD per i CPE trovati da `nmap-scan`. Chiave API facoltativa (`api_key_env`, da autorizzare in `PLUGIN_ENV_ALLOW`). Finding `cve`. [Scheda](plugins/cve-lookup.md) |
| `osv-lookup` | scan | Vulnerabilità OSV dei pacchetti di `package-inventory` o `sbom-import`. Finding `package-vuln`. [Scheda](plugins/osv-lookup.md) |
| `csaf-advisory` | scan | Advisory CSAF 2.0 dei vendor (provider-metadata di Siemens, Cisco, Red Hat, SUSE, Schneider o i provider scelti dall'aggregatore del BSI): `changes.csv` e feed ROLIE pubblici della finestra `since_days`, firma OpenPGP verificata con le chiavi dall'impronta dichiarata, hash sha512/sha256. Confronto con pacchetti (purl), servizi (CPE) e prodotti OT scritti a mano, range vers e forme dei vendor; confidenza high/medium/low (low esce info). Finding `vendor-advisory` con `evidence.cves` per kev, epss e vuln-priority-intel; con `vex: true` regole `suppress` con scadenza per la porta `rules` di finding-filter. Un provider o un advisory non letto o rifiutato: niente `findings`. [Scheda](plugins/csaf-advisory.md) |
| `container-scan` | scan | Vulnerabilità di un'immagine container con trivy (Requires `trivy`): pacchetti di sistema e librerie, `--scanners vuln` soltanto, immagine validata dopo `--`, database nel rootfs con `skip_db_update`/`offline_scan`, credenziali del registry da variabili d'ambiente. JSON ≤ 64 MiB, `max_vulns` ≤ 10000, `timeout_ms` ≤ 540000. Finding `package-vuln`, arricchibili da kev-check ed epss-score. [Scheda](plugins/container-scan.md) |
| `registry-audit` | inventory | Inventario dei registry OCI: v2 generico (Docker Hub, Quay, GitLab, ...) con token flow e realm solo sullo stesso dominio, Harbor, GHCR, ECR (SigV4), Artifact Registry (service account), ACR (v2, `/acr/v1` e proprietà ARM facoltative). Solo elenchi e HEAD dei manifest, mai layer; ultimi `max_tags` (≤ 50) tag per repository, `max_repositories` ≤ 2000, risposte ≤ 8 MiB. Repository pubblici (accesso anonimo verificato, visibilità, policy, IAM), tag mutabili, scansione al push spenta, catalogo anonimo, admin user di ACR. Immagini come Items sulla porta `image`. Credenziali solo da variabili d'ambiente. Finding `registry-misconfig`. [Scheda](plugins/registry-audit.md) |
| `image-trust` | scan | Fiducia di un'immagine container dai soli metadati del registry (client OCI via netguard, mai i layer): firme cosign/Notation (tag `.sig` e referrers), verifica con cosign (Requires `cosign`, proxy netguard) contro identità keyless o chiave pubblica, provenance SLSA (cosign, bundle sigstore, BuildKit), pinning per digest, EOL della base dichiarata (`org.opencontainers.image.base.name`) con `plugins/eol`. Un controllo non completato non emette findings. Finding `image-trust`. [Scheda](plugins/image-trust.md) |
| `iac-scan` | scan | Infrastruttura come codice con trivy (Requires `trivy`, lo stesso dell'immagine): `trivy repo` su un repository https o `trivy fs` su un archivio tar/tar.gz/zip in base64 estratto in una cartella 0700 (≤ 32 MiB, ≤ 256 MiB estratti, niente link). Terraform, CloudFormation, Kubernetes, Helm, Dockerfile, ARM con i check embedded (`--skip-check-update`) e senza moduli remoti (`--offline-scan`, salvo `allow_module_downloads`); segreti con chiave `secretmask`. Token da variabile d'ambiente legato a `token_host`. Finding `iac-misconfig` e `code-secret`. [Scheda](plugins/iac-scan.md) |
| `repo-scan` | scan | Repository git clonato in-process con go-git via netguard (shallow, `history_depth` ≤ 1000 commit, tetto `max_download_mb`, niente checkout, hook né configurazione del repository): segreti di HEAD e della storia recente con Betterleaks (Requires `betterleaks`, mai `--validation`), chiave `secretmask` uguale a js-secrets; SAST facoltativo con opengrep (rootfs con `--build-arg OPENGREP=1`) e solo regole locali, quelle scritte per checkmate più un pack montato dall'operatore (niente regole del Semgrep Registry); pacchetti dei lockfile di HEAD con `plugins/lockfilekit` sull'uscita `packages` per osv-lookup. Soppressioni del repository ignorate salvo `honor_suppressions`. Token da `token_env` legato a `token_host`. Finding `code-secret` e `sast`. [Scheda](plugins/repo-scan.md) |
| `kev-check` | scan | Arricchimento: le CVE in ingresso presenti nel catalogo CISA KEV salgono a critical, con dateAdded, dueDate, uso in ransomware e azione richiesta in evidence. Catalogo in memoria a tempo (≤ 32 MiB). Passa a valle tutti i finding. [Scheda](plugins/kev-check.md) |
| `epss-score` | scan | Arricchimento: EPSS e percentile di FIRST per le CVE in ingresso, a blocchi di 100; da EPSS ≥ 0.5 (configurabile) almeno high. Passa a valle tutti i finding. [Scheda](plugins/epss-score.md) |
| `exploit-intel` | scan | Arricchimento: exploit pubblici per le CVE in ingresso da Exploit-DB (`files_exploits.csv`), moduli Metasploit (`modules_metadata_base.json`) e, facoltativo, PoC-in-GitHub di nomi-sec. `exploit_public`, `exploit_sources`, `exploit_refs` in evidence; gravità alzata solo con `severity`. Indice in cache in memoria e su disco (≤ 64/128 MiB per catalogo), mirror https. Passa a valle tutti i finding. [Scheda](plugins/exploit-intel.md) |
| `vuln-priority-intel` | transform | Decisione SSVC della CISA (Track, Track\*, Attend, Act) per asset e CVE: Exploitation, Automatable e Technical Impact dall'ADP di CISA Vulnrichment (record per CVE in cache), sfruttamento attivo e ransomware da CISA KEV e, con `vulncheck_token_env`, dal backup giornaliero di VulnCheck KEV (zip verificato con sha256, attribuzione obbligatoria). Mission & Well-being da `asset_mission`, dalla pagina Asset o dal default. Senza ADP decisione `none`. Finding `ssvc` derivati (Act critical, Attend high, mai sotto i membri), uscita `decisions`; fonte giù o oltre `max_cves` (≤ 5000): niente `findings`, ingresso su `unchecked`. [Scheda](plugins/vuln-priority-intel.md) |
| `dnsbl-check` | scan | IP (IPv4 e IPv6 nibble) e domini contro DNSBL configurabili (default Spamhaus ZEN e DBL, SpamCop, Barracuda); i codici di errore di Spamhaus non valgono come elencato. Finding `reputation`. [Scheda](plugins/dnsbl-check.md) |
| `asn-lookup` | scan | ASN, holder, prefisso e paese degli asset da RIPEstat; finding `exposure` solo per paesi o ASN fuori da `allowed_countries`/`allowed_asns`. [Scheda](plugins/asn-lookup.md) |
| `threat-intel` | scan | IP e domini su abuse.ch URLhaus e ThreatFox (Auth-Key obbligatorio, `auth_key_env`), AlienVault OTX (`otx_key_env`), reputazione AbuseIPDB dei soli IP (`abuseipdb_key_env`, punteggio minimo e finestra configurabili, mai `verbose`) e VirusTotal solo con chiave Premium dichiarata (`virustotal_premium`). Finding `threat-intel`, high per host di malware o C&C, punteggio di abuso ≥ 75 o ≥ 5 motori. [Scheda](plugins/threat-intel.md) |
| `greynoise` | scan | IPv4 pubblici sulla Community API di GreyNoise (chiave facoltativa, `api_key_env`): noise, riot, benign o malicious in evidence sui finding dell'IP, finding `threat-intel` (`greynoise/ip`) solo per i malevoli. ≤ 100 IP per esecuzione, una richiesta al secondo. [Scheda](plugins/greynoise.md) |
| `shodan-host` | scan | Porte, banner e vulnerabilità che Shodan vede di un asset (`api_key_env` obbligatoria). Finding `internet-exposure` per porta e `cve` che si fondono con quelli di cve-lookup. [Scheda](plugins/shodan-host.md) |
| `breach-check` | scan | Have I Been Pwned: violazioni in cui compaiono gli account dei domini verificati (`api_key_env` obbligatoria per `domain-search`), solo conteggi per violazione e mai indirizzi o alias; modo `catalog` senza chiave per le violazioni subite da un sito. 429 con `Retry-After` entro `max_retry_wait_s`. Finding `breach-exposure`, high se sono uscite password. [Scheda](plugins/breach-check.md) |
| `leak-exposure-monitor` | scan | Tracce dell'organizzazione fuori dal perimetro, solo conteggi e metadati: codice pubblico su GitHub che cita domini o marcatori interni (ricerca del codice con il token del cliente, mai il contenuto dei file; repository privati ed `exclude_owners` scartati; `granularity: term` per i soli conteggi) e log di infostealer di HIBP per i domini verificati (`email-domain`, `website-domain`), ridotti subito a conteggi. Termini con la forma di un segreto rifiutati. Note di privacy (GDPR, DPIA) nella scheda. Finding `code-leak` e `stealer-exposure`; ricerca troncata o dominio non servito: niente `findings`. [Scheda](plugins/leak-exposure-monitor.md) |
| `cti-ioc-match` | scan | IOC da MISP (restSearch to_ids con warninglist), OpenCTI (GraphQL) o una collezione TAXII 2.1, in sola lettura con token da variabile d'ambiente e `CTI_IOC_MATCH_ALLOWED_HOSTS`; solo pattern STIX semplici. Confronto con IP, nomi, CNAME, SAN e impronte dei certificati (tls-check), JARM/JA4 e IP o domini nei banner. `tlp_max` (mai TLP:RED, senza TLP vale AMBER), IP privati e CDN esclusi, `max_iocs` ≤ 200000. Finding `ioc-match` derivati con `members`, uscita `iocs` per un sighting; piattaforma giù o elenco tagliato: niente `findings`. [Scheda](plugins/cti-ioc-match.md) |
| `ransomware-watch` | scan | Domini, ragioni sociali e fornitori fra le vittime annunciate sui leak site, con l'API PRO di ransomware.live (`api_key_env` obbligatoria, chiave dell'utente) o RansomLook (CC BY 4.0, attribuzione nei finding). Solo metadati, niente Tor né download. Finding `ransomware-victim`: `critical` sul dominio esatto (`exact_severity`), `info` per nome o etichetta del dominio. Una ricerca fallita: niente `findings`. [Scheda](plugins/ransomware-watch.md) |
| `subdomain-enum` | scan | Sottodomini passivi da Certificate Transparency (crt.sh), risoluzione DNS facoltativa; itera un nome alla volta. Finding `subdomain`. [Scheda](plugins/subdomain-enum.md) |
| `subdomain-takeover` | scan | CNAME orfani verso servizi esterni (S3, GitHub Pages, Heroku, Azure, Shopify, Fastly, Netlify, Zendesk e altri, catalogo incorporato): catena CNAME con query DNS proprie, NXDOMAIN, una sola GET di conferma. Non rivendica nulla. Ingresso da config, da un nome o dall'uscita `subdomains` di `subdomain-enum`; `max_hosts` ≤ 1000, `concurrency` ≤ 50. Finding `subdomain-takeover`, high se confermato. [Scheda](plugins/subdomain-takeover.md) |
| `dangling-dns` | scan | Record DNS verso risorse che altri possono prendere: deleghe NS a domini non registrati o scaduti (RDAP, bootstrap IANA) e deleghe orfane (referral della zona madre, SOA senza autorità), MX verso domini scaduti, A/AAAA verso IP cloud (plugins/cloudranges) fuori dall'inventario di `cloud_assets` e muti su 80/443. Solo osservazione, `max_hosts` ≤ 1000, `max_rdap` ≤ 200. Finding `dangling-dns`. [Scheda](plugins/dangling-dns.md) |
| `edge-shield` | scan | CDN e WAF (Cloudflare, Akamai, Imperva, Sucuri, Fastly, CloudFront, Azure Front Door, Bunny) da CNAME, intervalli IP (plugins/cloudranges e API Imperva, con snapshot) e header; origine raggiungibile direttamente su IP candidati con SNI e Host del nome, confronto di body normalizzato, titolo, Location e certificato. Solo GET /, nessun redirect seguito, `max_probes` ≤ 2000. Uscite `protected` e `unprotected`, finding `edge-exposure`. [Scheda](plugins/edge-shield.md) |
| `ct-monitor` | scan | Certificati emessi per i propri domini nei log CT: SSLMate CT Search API con cursore `after=` nello **stato persistente del nodo** (chiave facoltativa `api_key_env`), crt.sh come ripiego a una richiesta ogni 12 s. CA non ammessa (`allowed_cas`), CAA secondo RFC 8659, wildcard inattesi, nomi nuovi dopo il pregresso (porta `new_names`). Le anomalie restano aperte fino alla scadenza del certificato. ≤ 20 domini. Finding `ct-certificate`. [Scheda](plugins/ct-monitor.md) |
| `lookalike-domains` | scan | Domini simili ai propri registrati da altri: permutazioni in stile dnstwist reimplementate in Go (typo, omoglifi IDN, bitsquatting, tld-swap, dictionary; NOTICE Apache-2.0), NS/A/AAAA/MX con ritmo e riconoscimento delle wildcard, RDAP (registrazione, registrar), simhash della home facoltativo via netguard (512 KiB). `max_candidates` ≤ 5000. Finding `lookalike-domain`, high con MX, registrazione recente o contenuto simile. [Scheda](plugins/lookalike-domains.md) |
| `risk-score` | transform | Punteggio di rischio per finding e per asset: gravità × sfruttabilità (KEV, exploit pubblici, EPSS) × esposizione (porta aperta, Internet) × criticità dell'asset (da config o dalla pagina Asset, contesto `asset_meta`). Uscite `prioritized` e `assets`, finding `risk` (uno per asset). [Scheda](plugins/risk-score.md) |
| `finding-correlate` | transform | Raggruppa i finding in issue: stessa porta fra kind diversi, stessa CVE su molti asset, catene di attacco (10 regole incluse) più regole JSON dell'utente, senza valutare codice. Finding `correlation`. [Scheda](plugins/finding-correlate.md) |
| `compliance-map` | transform | Mappatura indicativa dei finding su CIS Controls v8, OWASP Top 10 2021, ISO/IEC 27001:2022 Annex A, NIS2 art. 21(2), PCI DSS 4.0 e DORA art. 8-10. Report per framework, finding `compliance`. [Scheda](plugins/compliance-map.md) |
| `remediation-advisor` | transform | Piano di rimedio da una base di conoscenza incorporata (passi in italiano, sforzo, riferimenti), per asset e con i quick win prima. Non emette finding. [Scheda](plugins/remediation-advisor.md) |
| `finding-filter` | transform | Soppressioni e rischi accettati con motivo obbligatorio e scadenza; regole scadute riportate. Regole anche da un nodo sulla porta `rules` (le `vex_rules` di csaf-advisory). La lista filtrata esce su `kept`, non su `findings`: lo storico resta quello degli scanner. [Scheda](plugins/finding-filter.md) |
| `llm-triage` | llm | Sintesi in italiano dei finding da Anthropic o OpenAI-compatibile: executive summary, rischi principali, passi successivi. Ingresso ridotto in modo deterministico e delimitato come dato non fidato; solo testo, nessun finding. [Scheda](plugins/llm-triage.md) |
| `llm-root-cause` | llm | Cluster deterministici dei finding per causa radice (pacchetto, CVE, configurazione su più asset, proprietario da `asset_meta`); il modello (Anthropic o OpenAI-compatibile, come llm-triage) scrive solo titolo e spiegazione, fra delimitatori con nonce, con cache nello stato del nodo per chiave e hash dei membri. Finding `root-cause` con titolo deterministico. [Scheda](plugins/llm-root-cause.md) |
| `fp-likelihood` | transform | Probabilità che una CVE trovata a monte sia un falso positivo da backport: distribuzione, pacchetto sorgente e versione installata dalle evidenze (package-vuln), dall'inventario (porta `packages`), dalla config `assets` o dal banner (porta `services`, revisione Debian/Ubuntu di OpenSSH); stato del pacchetto dal bundle JSON del Debian security tracker (streaming, ≤ 512 MiB), dai record OSV di Ubuntu e dai VEX CSAF di Red Hat (anche Rocky e AlmaLinux), con confronto dpkg/rpm esatto e flussi EUS. Cache nel processo e nello stato del nodo. **Propone** il triage (`proposals`, finding info `fp-candidate` con l'impronta d'origine) e non filtra nulla: notifiche e storico restano dello scanner. Fonte giù o oltre `max_cves`: niente `findings`. [Scheda](plugins/fp-likelihood.md) |
| `poc-verify` | exploit | Prova di concetto costruita con un LLM per ogni finding ed eseguita come **sola verifica non distruttiva** da un'allowlist fissa in Go (header mancante/debole, valore riflesso con un marcatore benigno, banner/versione, raggiungibilità, setup X11 senza autorizzazione). Il modello suggerisce solo il controllo e scrive impatto e passi; il bersaglio è **sempre l'asset del finding**, l'esito confermato/non confermato è **deterministico**, tutto passa da netguard (non `RawNetwork`). `solo_cve`, `max_verifiche`, `alza_gravita` solo se confermato, `per_x11`. Effetti `intrusive`, `net:public`, `net:private`, `secrets`. Finding `poc-verified`, porte `poc` e `report`. [Scheda](plugins/poc-verify.md) |
| `fair-quant` | transform | Rischio annualizzato in valuta per asset, "FAIR-inspired": perdita per evento P10-P90 dalla tabella `magnitude` dell'organizzazione (obbligatoria; per glob, criticità della pagina Asset o default; un asset senza voce resta non quantificato), probabilità annua per classe (kev, exploit_public, epss_high, gravità) con ipotesi di default larghe e sostituibili; EPSS sceglie solo la classe. Monte Carlo lognormale con seme fisso, sempre P10/P50/P90 a due cifre significative, ipotesi nel `summary`. Uscite `quantified`, `unquantified`; finding `risk-quant` solo con `emit_findings` e soglie del cliente. [Scheda](plugins/fair-quant.md) |
| `hello-scan` | scan | Esempio di plugin a doppio runtime |
| `reach` | healthcheck | DNS, TCP, HTTP con status attesi, latenza, scadenza del certificato |
| `port-report` | healthcheck | Riepilogo di una lista di porte aperte |
| `import-inventory` | inventory | Importa il baseline delle porte attese di un host |
| `cloud-inventory` | inventory | Asset pubblici di un account AWS (IP di EC2, Elastic IP, load balancer internet-facing), Azure (IP pubblici) o GCP (indirizzi esterni, forwarding rule, VM) con credenziali di sola lettura da variabili d'ambiente; itera un asset alla volta. Firma SigV4 e OAuth2 nel plugin, host delle API fissi, ≤ 1000 asset e 30 regioni. Finding `cloud-exposure` per i bucket S3 senza blocco dell'accesso pubblico o con policy pubblica. [Scheda](plugins/cloud-inventory.md) |
| `surface-scope` | inventory | Unisce le uscite della discovery (subdomain-enum, cloud-inventory, liste, finding; fino a tre porte, più `search` di tipo `unscoped` per internet-search-discovery) in un elenco unico di nomi, IP e URL con la provenienza, e applica lo scope obbligatorio (domini, CIDR, esclusioni prioritarie, provider esclusi da cloudranges). Un host alla volta sulla porta `host`, errore oltre `max_items` (≤ 1000). Con un inventario collegato emette finding `shadow-asset`. Nessuna rete. [Scheda](plugins/surface-scope.md) |
| `internet-search-discovery` | inventory | Discovery passiva su Shodan o Censys Platform con la chiave del cliente (BYOK, `api_key_env` obbligatoria): IP e nomi che rispondono alle query, con un budget di crediti per run (`max_credits` ≤ 100; su Shodan saldo e conteggio gratuiti pianificano le pagine, `estimate_only` stima senza spendere). L'uscita `candidates` è di tipo `unscoped` e si collega solo all'ingresso `search` di surface-scope; una ricerca fallita la fa mancare, una fermata dal budget la marca parziale (niente `shadow-asset`). Nessun contatto con gli host, nessun finding. [Scheda](plugins/internet-search-discovery.md) |
| `cmdb-import` | inventory | Asset da NetBox (token `nbt_` Bearer o legacy `Token`), ServiceNow CMDB (Table API paginata, solo i campi mappati), LDAP/AD (solo TLS, ricerca paginata) o CSV, con owner, criticità tradotta, ambiente e tag. Un CI per giro sulla porta `host` (≤ 1000, oltre fallisce), l'inventario dichiarato per `surface-scope` e le righe `meta` per `asset-meta-sync@builtin`. Con la discovery collegata emette `stale-ci` dopo `stale_after` assenze consecutive (stato persistente del nodo). Credenziali da variabili d'ambiente, tutto via netguard. [Scheda](plugins/cmdb-import.md) |
| `scanner-import` | inventory | Normalizza i report di Nessus (.nessus v2), Greenbone/OpenVAS, Qualys (Host Detection List, Asset Data Report), Burp (XML), Prowler (OCSF), kube-bench, kubescape, trivy k8s e SARIF 2.1.0 in finding `scanner-vuln` (CVE in `evidence.cves` per kev-check ed epss-score), `cloud-misconfig`, `k8s-misconfig`, `node-benchmark`. XML difensivo, redazione di cookie e token, `cve`/`open-port` solo su `native` salvo `map_native`. Un report parziale (host attesi mancanti, scansione interrotta) non emette findings; ≤ 10000 finding. Nessuna rete. [Scheda](plugins/scanner-import.md) |
| `netblock-recon` | inventory | Discovery dallo spazio IP: da ASN (RIPEstat `announced-prefixes`, `sourceapp`), CIDR o IP i prefissi, il blocco RDAP del RIR, l'etichetta cloud (plugins/cloudranges) e, sui blocchi fino a /22, PTR e SAN TLS con un solo handshake (opt-in). `org:<nome>` dà solo suggerimenti di ASN. Uscite `names`, `ips`, `prefixes` da passare a surface-scope; `max_ips` ≤ 16384. Finding `netblock-asset` per gli IP in uso. [Scheda](plugins/netblock-recon.md) |
| `package-inventory` | inventory | Pacchetti installati con versione (dpkg/apk) |
| `ssh-host-inventory` | inventory | Inventario autenticato di un host Linux via SSH (golang.org/x/crypto/ssh) con un account dell'operatore e un elenco fisso di comandi di sola lettura, mai da config: os-release, pacchetti dpkg/rpm/apk con nome sorgente ed ecosistema OSV della release (`Debian:12`, `Rocky Linux:9`) per osv-lookup, socket in ascolto (`ss` o `/proc/net`), aggiornamenti di sicurezza in attesa, riavvio richiesto, `sudo -n sshd -T` solo con `sudo`. Chiave host obbligatoria (known_hosts o impronte, niente TOFU), segreti da variabili d'ambiente, uscita ≤ 32 MiB per comando. Finding `host-config` e `os-eol`, uscite `packages`, `listening`, `facts`. [Scheda](plugins/ssh-host-inventory.md) |
| `winrm-inventory` | inventory | Inventario autenticato di un host Windows via WinRM HTTPS (5986; HTTP rifiutato) con NTLM (go-ntlmssp, mai Basic se non scelto) o Basic dentro TLS, certificato verificato (CA di sistema, `ca_cert` o impronta SHA-256). Sola lettura WS-Management su un elenco fisso: Enumerate/Pull di `Win32_OperatingSystem`, `Win32_QuickFixEngineering`, `Win32_InstalledWin32Program` (mai `Win32_Product`), `MSFT_MpComputerStatus`, `MSFT_NetFirewallProfile`, `Win32_EncryptableVolume`, e `StdRegProv` GetDWORDValue/GetStringValue per UBR, RunAsPPL, LmCompatibilityLevel e WDigest; niente WinRS né PowerShell. CVE aperte confrontando la FixedBuild dei CVRF mensili di MSRC (≤ 24 mesi, cache in memoria) con build e UBR. Finding `package-vuln` (`windows/<release>/<CVE>`, per kev-check ed epss-score), `host-config` (`windows/*`) e `os-eol`; uscite `software`, `hotfixes`, `facts`. [Scheda](plugins/winrm-inventory.md) |
| `sbom-import` | inventory | Pacchetti di una SBOM CycloneDX (JSON 1.2-1.6) o SPDX (JSON 2.2/2.3), da config (≤ 2 MiB) o da un nodo a monte, con l'ecosistema OSV ricavato dal purl; stessa forma di `package-inventory`, per `osv-lookup`. `max_components` ≤ 10000; nessuna rete, nessun finding. [Scheda](plugins/sbom-import.md) |
| `sbom-generate` | inventory | SBOM di un'immagine container con trivy (Requires `trivy`, proxy netguard): CycloneDX 1.6 o SPDX 2.3 JSON (≤ 10 MiB) sulle porte `sbom` e `attachment` (per notify) e pacchetti OSV nella forma di `sbom-import` per `osv-lookup`. Nessuna ricerca di vulnerabilità; con `license_policy` (deny/allow SPDX, espressioni OR/AND/WITH) finding `license-policy`. [Scheda](plugins/sbom-generate.md) |
| `lockfile-inventory` | inventory | Pacchetti da 12 formati di lockfile e manifest (package-lock, yarn 1/Berry, pnpm v5-v9, go.mod con replace, requirements fissati con ==, poetry, Pipfile, Cargo, composer, Gemfile, pom.xml con proprietà, NuGet) da URL via netguard, da `mount_dir` o dalla config; ecosistema OSV, purl, file e origine (`production`, `repo`, `mount`) per pacchetto, versioni non risolte nel summary. File ≤ 32 MiB, `max_packages` ≤ 10000 (oltre fallisce); un file illeggibile ferma il nodo. Stessa forma di `package-inventory`, per `osv-lookup`; nessun finding. [Scheda](plugins/lockfile-inventory.md) |
| `baseline-diff` | diff | Porte aperte confrontate col baseline: emette `drift` solo sulle differenze |
| `change-watch` | diff | Impronta SHA-256 del certificato TLS (o della chiave pubblica), dei record DNS di un nome o del contenuto di una pagina (con parti dinamiche tolte da regex RE2) confrontata con le impronte attese: emette `changed` solo sui cambi. ≤ 50 oggetti, pagine ≤ 8 MiB. Finding `change-watch`, uno per oggetto. [Scheda](plugins/change-watch.md) |
| `endpoint-coverage` | diff | Dispositivi di Defender for Endpoint e Intune (una app Entra ID con permessi di sola lettura, solo GET) confrontati con gli host scoperti (smb-audit, port-scan, csv) e con i computer di ad-ldap-audit, per FQDN, nome breve e IP. Agenti mancanti, stantii o compromessi, antivirus disattivato, dispositivi non conformi o non sincronizzati; i match ambigui vanno in `uncertain`, mai fra i non protetti. `@odata.nextLink` solo sullo stesso host, ≤ 90 chiamate/min a Defender, `429` rispettati. Finding `endpoint-coverage` solo con paginazione completa su tutte le fonti; uscite `uncovered`, `covered`, `uncertain`. [Scheda](plugins/endpoint-coverage.md) |
| `expect` | diff | Risultati reali confrontati con una tabella di attesi (es. CSV) |
| `alert` | alert | Prepara un allarme strutturato (titolo, gravità, impronta) e lo lascia passare solo sopra la soglia. **Non invia nulla**: va collegato a `notify`. Per i finding non serve (collegarli direttamente a `notify`); resta per drift, `expect` e dati senza gravità. [Scheda](plugins/alert.md) |
| `notify` | alert | Consegna via webhook, Slack, Microsoft Teams (Adaptive Card, testo non interpretato) o email, oppure come eventi PagerDuty Events API v2 (un trigger per finding, `dedup_key` = impronta; un resolve con la stessa chiave per i finding risolti da `finding-events`; `url` solo https su `pagerduty.com`). I finding con `event: resolved` hanno titolo e righe «risolto». Porta `findings`: riepilogo dei finding sopra `min_severity` (titolo con i conteggi, i primi `max_items` per gravità, «… e altri K»; con `only_if_any` non invia nulla se non c'è niente sopra la soglia), campi non fidati protetti in Slack. Porta `alert`: l'allarme di `alert` o un testo, come sempre. Porta `attachment` (solo email): un file PDF, HTML, CSV o ZIP fino a 10 MiB, come quello di `findings-report` o di `evidence-pack`, con il nome ripulito. Segreti da variabili d'ambiente; non emette `findings`. [Scheda](plugins/notify.md) |
| `jira-ticket` | alert | Un issue Jira per finding (Cloud v3 con ADF, Server/DC v2 con wiki markup), senza doppioni: etichetta `checkmate-<impronta[:16]>` o campo personalizzato. Scrive solo se la gravità cambia; `max_issues` (20) e `dry_run`. Token da `api_token_env`. Non chiude gli issue: lo fa `ticket-sync`. [Scheda](plugins/jira-ticket.md) |
| `github-issue` | alert | Un issue GitHub/Enterprise per finding, deduplicato per etichetta o marcatore nascosto nel corpo; riapertura facoltativa, `max_issues` e `dry_run`. Corpo Markdown con campi protetti e menzioni neutralizzate. Token da `token_env`. [Scheda](plugins/github-issue.md) |
| `remediation-pr` | alert | PR in bozza su GitHub/Enterprise o MR in bozza su GitLab per i finding `package-vuln` (bump patch/minor in go.mod, package.json, requirements, pom.xml) e `iac-misconfig` (patch di una riga da modelli revisionati). `dry_run` (default) calcola il piano con le righe esatte e un digest senza scrivere; `apply` apre solo il piano arrivato sulla porta `plan`, che ha `RequiresApproval` e accetta soltanto l'uscita `approved` di approval-gate. Mai merge, lockfile lasciati alla CI, `max_prs` (≤ 20), branch derivato dal contenuto (niente doppioni), repository in `REMEDIATION_PR_ALLOWED_REPOS`. Token da `token_env`; nessuna uscita `findings`. [Scheda](plugins/remediation-pr.md) |
| `siem-forward` | alert | Un evento per finding verso un SIEM: syslog RFC 5424 (UDP/TCP/TLS, structured data), CEF, Splunk HEC, Elastic/OpenSearch `_bulk`, webhook firmato HMAC-SHA256. Lotti, `max_events` (1000), backoff su 429/5xx, `ca_file`. Uscita `delivered`. [Scheda](plugins/siem-forward.md) |
| `servicenow-ticket` | alert | Un incident ServiceNow per finding via Table API, deduplicato per `correlation_id` = impronta (cercata prima di creare); impatto/urgenza dalla gravità, nota di lavoro quando cambia, `max_tickets` (20) e `dry_run`. Istanza `https://*.service-now.com` salvo `allow_custom_host`; basic auth o token OAuth da variabile d'ambiente. Non chiude gli incident: lo fa `ticket-sync`. [Scheda](plugins/servicenow-ticket.md) |
| `ticket-sync` | alert | Chiude e riapre i ticket di `jira-ticket`, `servicenow-ticket` e `github-issue` (stessa chiave di deduplicazione) dagli eventi di `finding-events`: `resolved` chiude con un commento di verifica (Jira per nome di transizione o categoria done, ServiceNow Resolved 6, GitHub `state_reason`), `reopened` e `changed` riaprono solo i ticket chiusi da ticket-sync (etichetta `checkmate-sync-closed` o `close_notes`). Solo finding con `event` di finding-events; non crea ticket, non tocca quelli chiusi a mano. `dry_run` di default, `max_transitions` (20), backoff su 429. [Scheda](plugins/ticket-sync.md) |
| `cti-sighting-push` | alert | Sighting in MISP (`/sightings/add`), OpenCTI (`stixSightingRelationshipAdd`) o TAXII 2.1 (oggetti `sighting` STIX) per gli indicatori trovati da `cti-ioc-match` (porte `iocs` e `findings`). `dry_run` di default; il token parte solo verso la URL a cui l'operatore lo lega in `CTI_SIGHTING_PUSH_TARGETS`; `tlp` obbligatorio e mai sotto quello dell'indicatore; `kinds` ammessi (default `ioc-match`). Alla piattaforma va solo l'indicatore con il numero di asset, mai gli asset. [Scheda](plugins/cti-sighting-push.md) |
| `defectdojo-push` | alert | Finding a DefectDojo con `reimport-scan` (default) o `import-scan` nel formato Generic Findings Import, per prodotto/engagement/test indicati per nome; impronta in `unique_id_from_tool`, `close_old_findings` rifiutato se l'ingresso è tagliato, `dry_run`. Token da `api_token_env`. [Scheda](plugins/defectdojo-push.md) |
| `markdown-report` | transform | Report Markdown o testo dai finding: riepilogo per gravità, i più gravi, dettaglio per asset. Campi non fidati protetti. Uscita `report` per notify, email o LLM. [Scheda](plugins/markdown-report.md) |
| `exec-brief` | transform | Brief per la direzione in Markdown, HTML e PDF (Noto Sans, ≤ 10 MiB) dai riepiloghi di findings-report, sla-breaches, finding-events e risk-score: nuovi contro risolti, aderenza SLA con obiettivo, MTTR per gravità, backlog per owner, asset più a rischio, copertura, trend sul brief precedente (stato del nodo). Sintesi a template o da LLM (solo aggregati numerici, ogni numero verificato sui KPI, altrimenti template). Uscite `report`, `alert`, `html`, `attachment`, `kpi`. Non emette finding. [Scheda](plugins/exec-brief.md) |
| `ai-report` | transform | Report tecnico ed esecutivo dai finding con l'aiuto di un LLM (Anthropic o endpoint OpenAI-compatibile, come llm-triage): pagina per la direzione (rischio complessivo, priorità, conteggi per gravità) e, per ogni finding, descrizione, impatto, prova/PoC (porta `poc` da poc-verify) e remediation. Esce in Markdown, HTML e PDF (Noto Sans, `pdffont`) più un oggetto strutturato. I conteggi e il rischio restano quelli degli scanner; al modello vanno solo numeri aggregati e testi ridotti dei finding fra delimitatori con nonce, e un numero senza riscontro fa scartare la sintesi e tornare al template. Senza chiave o provider giù usa il template e non fallisce (salvo `fail_on_error`); tutto passa da netguard. Uscite `report`, `html`, `attachment`, `analysis`, `alert`. Non emette finding. [Scheda](plugins/ai-report.md) |
| `sarif-export` | transform | Finding in SARIF 2.1.0: una regola per kind+key, livello dalla gravità, asset come posizione logica (e URI se è una URL), impronta in `partialFingerprints`. Uscita `report` (testo JSON, ≤ 12 MiB, i meno gravi tolti oltre `max_bytes`). Non contatta nessun servizio. [Scheda](plugins/sarif-export.md) |
| `agent` | llm | Nodo integrato nell'host (`agent@builtin`, Eino): dato un obiettivo, un LLM (endpoint OpenAI o compatibile, scelto in Impostazioni) sceglie quali plugin di `allowed_tools` chiamare, solo verso `targets` (verificato su ogni argomento-bersaglio, senza DNS). Niente `llm`, `alert` o `exploit` fra gli strumenti, tetti a turni, chiamate e tempo, uscite delimitate come dati non fidati. Uscite `report`, `result` (traccia dei passi) e i finding: su `findings` solo se ogni strumento ha guardato ogni destinazione, altrimenti su `agent_findings`. [Scheda](plugins/agent.md) |
| `sla-breaches` | diff | Nodo integrato nell'host (`sla-breaches@builtin`): legge dallo storico i finding aperti oltre la scadenza della politica SLA (Impostazioni → Scadenze SLA; default critical 7, high 30, medium 90, low 180 giorni da `first_seen`, info senza scadenza) e li emette come finding `sla-breach`, key l'impronta del finding d'origine. Filtri per gravità, workflow, kind e host; oltre `max_findings` (500, ≤ 5000) non emette `findings`. Con un trigger cron e `notify` avvisa dei ritardi. Ogni ritardo porta `owner`, `tags` e `criticality` dell'host. [Scheda](plugins/sla-breaches.md) |
| `findings-report` | transform | Nodo integrato nell'host (`findings-report@builtin`): il report dei finding come sono adesso, con i filtri della config (workflow, host, kind, gravità, tag, owner, criticità, triage, in ritardo), il confronto con `compare_days` giorni fa e i risolti di `include_resolved_days`. Uscite `report` (Markdown), `html`, `attachment` (PDF, HTML o CSV per notify email), `alert` e `result` (il riepilogo per exec-brief). È una vista: non emette `findings`. Con un trigger cron fa il report settimanale. [Scheda](plugins/findings-report.md) |
| `finding-events` | diff | Nodo integrato nell'host (`finding-events@builtin`): l'engine lo esegue per ultimo, dopo aver registrato i finding del run, ed emette cosa il run ha cambiato nello storico su `new`, `resolved`, `reopened`, `changed` ed `events` (porte vuote non emesse), ogni finding con `owner`, `tags` e `criticality` dell'host, più `result`. Non emette `findings`. Con `notify` avvisa solo delle novità e chiude gli incidenti PagerDuty; con `list-ops` instrada per proprietario. [Scheda](plugins/finding-events.md) |
| `asset-meta-sync` | inventory | Nodo integrato nell'host (`asset-meta-sync@builtin`): scrive owner, tag e criticità degli host della pagina Asset dalle righe a monte (CSV, CMDB letta con `http`). Solo i campi di `fields` (le note restano della console), stessa validazione della console, righe non valide scartate e riportate, `criticality_map` per tradurre i valori della sorgente, tag `merge` o `replace`; `dry_run`, `max_rows` (1000, ≤ 5000) e `max_changes` (200, ≤ 5000) oltre i quali non scrive nulla. Una transazione e un evento d'audit per host modificato. Non emette `findings`. [Scheda](plugins/asset-meta-sync.md) |
| `approval-gate` | transform | Nodo integrato nell'host (`approval-gate@builtin`): mette il run in attesa (`WAITING`, persistito, sopravvive ai riavvii) finché una persona approva o rifiuta dalla pagina Approvazioni (ruolo minimo `operator` o `admin`, eventuale elenco di email SSO) o con un link firmato HMAC, monouso e con scadenza (`signed_links`, richiede `CHECKMATE_PUBLIC_URL`). La richiesta esce su `pending` (da collegare a `notify`); poi lo stesso run prosegue, riusando ciò che non dipende dal gate, ed emette su `approved`, `rejected` e `decision`. Scadenza `timeout_hours` (72, ≤ 720) con `on_timeout` `reject` o `fail`. I link non restano negli output salvati. [Scheda](plugins/approval-gate.md) |
| `evidence-pack` | transform | Nodo integrato nell'host (`evidence-pack@builtin`): pacchetto di evidenze per l'audit ISO 27001, NIS2, DORA (art. 8-10, 24-25) o PCI DSS v4.0.1 come ZIP (≤ 10 MiB) con PDF di sintesi e CSV di controlli, finding aperti, risolti nel periodo, rischi accettati, aderenza SLA, run e copertura dell'inventario; evidenza ≤ 2 KiB per finding, celle CSV neutralizzate. Manifest SHA-256 firmato ed25519 con una chiave dedicata derivata dalla chiave dei segreti, verificabile con `GET /api/evidence-pack/public-key`. Stato dei controlli dall'ingresso `compliance` (report di compliance-map) o dai finding `compliance` dello storico. Supporto all'audit, non una certificazione; non emette finding. [Scheda](plugins/evidence-pack.md) |
| `exposure-graph` | transform | Nodo integrato nell'host (`exposure-graph@builtin`, assorbe cloud-attack-path): grafo asset → debolezze → relazioni dai finding aperti di tutti i workflow (triage e metadati degli host), dalle relazioni materializzate a fine run (tabella `relations`) e dagli ingressi `findings` e `relations` del run. Percorsi dall'internet (IP pubblici, `internet-exposure`, tag `internet-facing`, archi da internet) ai crown jewel (criticità, tag `crown-jewel`, `target_kinds`): archi di raggiungibilità e di controllo, visita in ampiezza con `max_depth` ≤ 6, `max_paths`, timeout. Un finding `attack-path` per coppia entry point → bersaglio (`<impronta entry>/<impronta bersaglio>`, passi e `members` in evidence), grafo per la console, porta `paths`. Niente `findings` oltre i tetti. [Scheda](plugins/exposure-graph.md) |
| `llm-router` | llm | Un LLM (Anthropic/OpenAI) sceglie quali rami a valle attivare. I dati scansionati arrivano al modello come dati delimitati. Una porta rischiosa o un drift attivano `alert` anche se il modello non lo sceglie |
| `csv` | transform | Legge un CSV e itera riga per riga |
| `split` | transform | Itera gli elementi di una lista |
| `collect` | transform | Chiude un'iterazione raccogliendo tutti i giri in una lista |
| `filter` | transform | Lascia passare il dato solo se la condizione regge: `exists`, `not_empty`, `equals`, `contains` e i confronti `gt`, `gte`, `lt`, `lte` su numeri o gravità (per rango). [Scheda](plugins/filter.md) |
| `list-ops` | transform | Operazioni su liste intere: where (anche `epss >= 0.5`, `severity >= high`), select, dedup, sort (numerico sui numeri, per rango sulle gravità), reverse, slice, count. [Scheda](plugins/list-ops.md) |
| `extract` | transform | Estrae un campo (es. `drift.host`) |
| `map-fields` | transform | Ricompone un oggetto scegliendo e rinominando i campi |
| `merge` | transform | Unisce fino a sei ingressi (`a`-`f`) in un oggetto, un campo per ramo, con nomi scelti in `name_a`-`name_f`. [Scheda](plugins/merge.md) |
| `constant` | transform | Emette un valore fisso |
| `cast` | transform | Converte il tipo del dato: numero, testo, booleano, lista, JSON |
| `template` | transform | Compone una stringa dai campi del dato |
| `http` | transform | Chiamata HTTP verso un endpoint esterno. Risposta ≤ 4 MiB, altrimenti errore; metadata cloud bloccati. Segreti solo per nome di variabile d'ambiente (`bearer_token_env`, `basic_password_env`, `secret_headers`, `secret_query`), ciascuno legato all'host in `HTTP_SECRET_HOSTS` (`NOME@host`; senza legame non parte); con un segreto solo https, nessun redirect, valori tolti da errori e risposta. [Scheda](plugins/http.md) |

### Funzioni della console

- **nl-workflow-builder** (editor dei workflow, pulsante «Descrivi»): una
  richiesta in italiano diventa una **bozza** di grafo e cron con il modello
  LLM delle Impostazioni, che riceve il catalogo dei plugin installati (porte
  tipizzate e campi della config) e risponde in structured output con l'enum
  degli ID, o in JSON mode. Il server la valida come al salvataggio (plugin,
  config, porte e tipi, DAG, cron) più bersagli solo espliciti e segreti solo
  come nomi `*_env`, con fino a 2 round di riparazione. Non salva e non
  esegue: la bozza va nell'editor e si salva con il normale salvataggio.
  `POST /api/workflows/draft`. [Scheda](plugins/nl-workflow-builder.md)

### Librerie condivise

Queste directory di `plugins/` sono librerie, non plugin: non hanno manifest
né binario e si compilano dentro i plugin che le usano.

- `plugins/xform`: percorsi e condizioni dei nodi di trasformazione, compresi
  i confronti d'ordine (`gt`, `gte`, `lt`, `lte`, su numeri o gravità per
  rango) di `filter` e `list-ops` e l'ordinamento numerico di `sort`.
- `plugins/netguard`: la difesa SSRF condivisa dai plugin di rete.
- `plugins/enrich`: la libreria dei plugin di arricchimento (`kev-check`,
  `epss-score`, `exploit-intel`, `dnsbl-check`, `asn-lookup`, `threat-intel`,
  `greynoise`, `shodan-host`): passaggio dei finding a valle con la stessa
  impronta, `findings` emessa solo se il nodo a monte ha guardato e la fonte
  ha risposto per intero, asset validati, limitatori e chiavi da variabile
  d'ambiente. `enrich.CVEsDi` legge le CVE di `cve`, `package-vuln` e, da
  `evidence.cves`, di `scanner-vuln`, `vendor-advisory` e `ssvc`. La regola è
  spiegata in
  [plugins/kev-check.md](plugins/kev-check.md#passaggio-dei-finding-e-proprietà).
- `plugins/consegna`: la libreria dei plugin di integrazione (`jira-ticket`,
  `github-issue`, `siem-forward`, `markdown-report`): decodifica dei finding
  in ingresso, segreti da variabili d'ambiente, URL di base, HTTP con tetti e
  ritentativi, escape. Nessuno di questi plugin emette un'uscita `findings`,
  che li renderebbe proprietari dei finding che inoltrano.
- `plugins/findingkit`: la libreria dei plugin che lavorano sui finding a
  monte (lettura da liste, `collect` e `merge`, deduplica con la regola
  dell'host, glob, host di un asset).
- `plugins/cloudranges`: a quale cloud o CDN appartiene un IP (AWS, GCP,
  Azure Service Tags, Cloudflare, Fastly, Oracle Cloud). Elenchi pubblici
  scaricati via netguard, cache in memoria con TTL (default 24 ore, al
  massimo 7 giorni), copia scaduta fino a 30 giorni e poi snapshot embedded
  rigenerato con `go generate`; ogni elenco dice da dove viene (`rete`,
  `cache`, `snapshot`) e perché. Prefissi più larghi di /8 (IPv4) o /16
  (IPv6) scartati. Per surface-scope, dangling-dns, netblock-recon,
  edge-shield.
- `plugins/eol`: client dell'API v1 di
  [endoflife.date](https://endoflife.date) (dati MIT, senza chiave) con
  cache, alias e redirect di slug seguiti solo dentro `/api/v1/products/`,
  tabella embedded dei prodotti che i plugin cercano e confronto versione →
  ciclo. Un prodotto sconosciuto o una versione senza ciclo non hanno esito:
  mai «supportato» per assenza di dati. Per `eol-software` e `os-eol`.
- `plugins/ntlminfo`: NTLMSSP NEGOTIATE (anche in SPNEGO), lettura del
  CHALLENGE (nome NetBIOS e DNS, dominio, foresta, versione) da qualunque
  buffer, AUTHENTICATE anonimo per la sola sessione nulla, e build di
  Windows → release di endoflife.date (os-eol solo se tutte le release con
  quella build sono fuori supporto). Mai risposte NTLM né credenziali. Per
  smb-audit e remote-access-audit, poi ad-ldap-audit e winrm-inventory.
- `plugins/secretmask`: maschera (prefisso pubblico del token e lunghezza,
  mai la parte finale), impronta `sha256` con separazione di dominio troncata
  a 12 cifre per la key `<regola>/.../<impronta>`, versione del ruleset in
  evidence, `Redigi` per testi ed errori e `Trapela` per i test. Per
  js-secrets, repo-scan, iac-scan, scanner-import.
- `plugins/pdffont`: il font Noto Sans (SIL OFL 1.1) incorporato una volta
  sola, con `Registra` per fpdf. Lo usano il report PDF dell'host
  (`services/report`) ed `exec-brief`.
- `plugins/imagekit`: riferimento d'immagine validato (grammatica di
  docker, mai un flag), controllo netguard del registry prima di uno
  strumento esterno, credenziali del registry da variabili d'ambiente legate
  a un solo registry, variabili del proxy netguard ed esecuzione con un
  tetto all'output. Per image-trust e sbom-generate.
- `plugins/sbomkit`: lettura di CycloneDX JSON 1.2-1.6 e SPDX JSON 2.2/2.3
  (componenti, purl, licenze) e traduzione dei purl negli ecosistemi di
  OSV. Per sbom-import e sbom-generate.
- `plugins/lockfilekit`: il parser dei lockfile e dei manifest di
  lockfile-inventory (12 formati, ecosistema OSV, purl, versioni non
  risolte), senza I/O: riceve i byte del file. Per lockfile-inventory e
  repo-scan.

### Analisi dei finding

I plugin di analisi (`risk-score`, `finding-correlate`, `compliance-map`,
`llm-root-cause`, `fp-likelihood`, `fair-quant`) emettono solo finding di kind propri e non riemettono quelli a monte, che
restano dello scanner che li ha prodotti; `remediation-advisor` e
`llm-triage` non emettono finding; `finding-filter` passa la lista filtrata su
`kept`. Il perché è in
[plugin-dev/03-findings.md](plugin-dev/03-findings.md#plugin-che-arricchiscono-o-analizzano-i-finding).
Un workflow tipico:

```
nmap-scan ──findings──────────────────▶ risk-score ──prioritized──▶ remediation-advisor ──report──▶ notify
    └──result──▶ cve-lookup ──findings──▶ risk-score.findings_b
```

### Avvisare sui finding

`alert` non invia nulla: prepara un allarme e lo lascia passare sopra una
soglia, e la consegna la fa `notify`. Per i finding non serve: hanno già una
gravità, e `notify` li riceve direttamente sulla porta `findings`.

```
nmap-scan ──findings──▶ notify (channel: slack, url_env: NOTIFY_SLACK_URL, min_severity: high)
```

`alert` resta per i dati senza gravità, come un drift:

```
baseline-diff ──drift──▶ alert (severity: high) ──alert──▶ notify
```

Dettagli in [plugins/notify.md](plugins/notify.md) e
[plugins/alert.md](plugins/alert.md).

### Avvisare solo delle novità, per proprietario

Collegato direttamente allo scanner, `notify` riceve **tutti** i finding visti
nel run, anche quelli aperti da mesi. Il nodo integrato `finding-events`
(`finding-events@builtin`) emette invece cosa il run ha cambiato nello
storico: porte `new`, `resolved`, `reopened`, `changed`, tutte insieme su
`events` (ognuno col campo `event`), e un riepilogo su `result`. Le porte
vuote non si emettono, quindi un `notify` collegato a `resolved` parte solo
quando qualcosa si è risolto. Ogni finding porta `owner`, `tags` e
`criticality` del suo host (pagina Asset), e `list-ops` con `where` instrada
per proprietario.

L'engine esegue `finding-events` **per ultimo**, quando il resto del run è
finito, e subito prima registra i finding raccolti fin lì con le regole di
sempre (si risolve solo se gli esiti sono riusciti e il nodo che produceva
il finding ha guardato); a fine run la registrazione completa non duplica
gli eventi. Il nodo va fuori dai cicli (dopo `collect` va bene).

Esempio completo, con un trigger cron ogni ora: gli host del sito hanno
`owner: team-web` e quelli delle API `owner: team-api` nella pagina Asset.

```
http-headers ─findings─▶ finding-events ─events─▶ list-ops (where owner equals team-web) ─out─▶ notify (Slack team web)
                                         ├─events─▶ list-ops (where owner equals team-api) ─out─▶ notify (Slack team API)
                                         └─events─▶ notify (channel: pagerduty, min_severity: critical)
```

- `finding-events`: `{"min_severity": "medium", "ignore_evidence": true}`;
- `list-ops`: `{"op": "where", "key": "owner", "cmp": "equals", "value": "team-web"}`;
- `notify` Slack: `{"channel": "slack", "url_env": "SLACK_TEAM_WEB_URL"}`;
- `notify` PagerDuty: `{"channel": "pagerduty", "routing_key_env": "PAGERDUTY_ROUTING_KEY", "min_severity": "critical"}`.

Al primo run ogni team riceve i suoi problemi (`new`). Ai run dopo, senza
cambiamenti, `events` non c'è e nessun `notify` parte. Quando il team web
corregge un header, il run dopo lo risolve: il suo canale riceve
`checkmate: 1 finding risolti (…)` con la riga `:white_check_mark:
*risolto*`, e PagerDuty riceve un `resolve` con la stessa `dedup_key` del
trigger (l'impronta) che chiude l'incidente. Dettagli in
[plugins/finding-events.md](plugins/finding-events.md).
