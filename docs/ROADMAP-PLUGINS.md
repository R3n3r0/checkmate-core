# Roadmap dei plugin di checkmate

> Stato: proposta, 26 novembre 2026 (branch `feature/plugin-orchestrator`).
> Parte dalla mappa del sistema attuale (`docs/PLUGINS.md`, `docs/plugins/*.md`, `docs/plugin-dev/*`, `docs/SECURITY.md`) e dalle verifiche di fattibilità fatte per ogni idea: licenze, costi, ToS, limiti di rate, vincoli della sandbox.
> Le idee arrivano da sei domini (superficie esterna, appsec, cloud, rete interna, intelligence, operations). Dopo la deduplica restano **53 plugin**, con 4 fusioni.

**Come si legge il punteggio.** Ogni plugin ha tre valori: **V** (valore, 1-5), **C** (combinabilità, 1-5) ed **E** (sforzo, 1-5). La combinabilità misura con quanti plugin esistenti si concatena e quante capacità end-to-end nuove apre. Il **potenziale** è `P = V × C / E`. Il valore è stato rivisto al ribasso quando la fonte è a pagamento, la licenza è problematica o il guadagno rispetto a quello che esiste già è modesto.

---

## 1. Sommario esecutivo

I 10 plugin con il potenziale più alto sono questi.

1. **surface-scope** (P 12,5): è il collante EASM. Unisce tutte le fonti di discovery, applica lo scope in un solo punto ed emette `shadow-asset`. Senza questo nodo nessun'altra discovery è sicura da collegare agli scanner attivi.
2. **web-fingerprint** (P 12,5): porta la catena CVE (cve-lookup, KEV, EPSS) sul livello applicativo web, che oggi è cieco. Ha lo stesso formato `services` di banner-grab.
3. **vuln-priority-intel** (P 12,5): aggiunge SSVC CISA, VulnCheck KEV e il flag ransomware sopra kev ed epss. Riusa `enrich` e costa poco.
4. **js-secrets** (P 10): trova segreti e source map nel JavaScript pubblico, che è una delle cause di incidente più frequenti. Gli host e gli endpoint che trova riaprono la discovery.
5. **ticket-sync** (P 10): chiude e riapre i ticket Jira, ServiceNow e GitHub sulla base di `finding-events`. Copre il gap più citato dagli utenti ITSM.
6. **web-crawl** (P 10): moltiplica i plugin web esistenti, che oggi guardano un solo URL, perché li fa girare per pagina con le Items.
7. **smb-audit** (P 10): copre SMBv1, la firma, NTLM info e Windows EOL senza credenziali. È la base di tutto il dominio "rete interna".
8. **scanner-import** (P 8,3): importa Nessus, Greenbone, Qualys, Burp, Prowler, kube-bench, kubescape e SARIF. Rende checkmate il piano di consolidamento: lifecycle, SLA e ticket unici.
9. **cmdb-import** con il sink `asset-meta-sync@builtin` (P 8,3): fa di NetBox, ServiceNow CMDB e AD la fonte di scope, owner e criticità.
10. **iac-scan** (P 8): fa shift-left con trivy, che è già nell'immagine, e ha lo sforzo minimo.

Ripartizione per tier: **Subito 15**, **Prossimo trimestre 22**, **Strategici 8**, **Da valutare 8**.

---

## 2. Mappa delle capacità

| Area | Oggi | Cosa aggiungono i nuovi plugin |
|---|---|---|
| **Superficie esterna (EASM)** | subdomain-enum (crt.sh), cloud-inventory, port/nmap/banner, tls-check, dns-mail/audit, rdap, takeover (solo CNAME) | Scope unico e shadow asset (**surface-scope**). Discovery per spazio IP (**netblock-recon**). Allarme CT (**ct-monitor**). Brand protection (**lookalike-domains**). NS/MX/A dangling (**dangling-dns**). CDN/WAF e origin bypass (**edge-shield**). Discovery passiva a pagamento (**internet-search-discovery**). |
| **App web e API** | http-headers, http-exposure (lista fissa), web-misconfig, nuclei (no OAST) | Crawl per pagina (**web-crawl**). Tecnologie, CPE ed EOL (**web-fingerprint**). Segreti JS (**js-secrets**). Spec OpenAPI e GraphQL (**api-surface**). Login, pannelli e JWT (**auth-surface**). IdP OIDC/SAML (**oidc-audit**). DAST passivo (**zap-baseline**). TLS completo (**tls-deep**). Screenshot (**web-screenshot**). |
| **Cloud e container** | cloud-inventory (asset pubblici), container-scan (immagine scritta a mano), db-exposure | Postura CIS e vault (**cspm-check**). Cluster (**k8s-audit**). Registry come inventario (**registry-audit**). Firma e provenance (**image-trust**). SBOM come artefatto (**sbom-generate**). Pannelli cloud-native (**cloudnative-exposure**). IaC (**iac-scan**). |
| **Codice e supply chain** | package-inventory (dpkg/apk), sbom-import, osv-lookup | Lockfile di 10 ecosistemi (**lockfile-inventory**). Segreti e SAST nei repo (**repo-scan**). Advisory CSAF e VEX dei vendor (**csaf-advisory**). PR di fix (**remediation-pr**). |
| **Rete interna** | port-scan e nmap solo TCP, ssh-audit, snmp, ftp, ntp | SMB (**smb-audit**). RDP, VNC, Telnet, X11 (**remote-access-audit**). AD/LDAP (**ad-ldap-audit**). UDP e LLMNR (**lan-discovery**). Inventario autenticato Linux (**ssh-host-inventory**) e Windows (**winrm-inventory**). Copertura EDR/MDM (**endpoint-coverage**). BMC e stampanti (**printer-bmc-audit**). OT (**ot-identify**). |
| **Intelligence** | kev, epss, exploit-intel, threat-intel, greynoise, shodan-host, dnsbl, asn, breach-check | SSVC e ransomware (**vuln-priority-intel**). IOC MISP, OpenCTI e TAXII (**cti-ioc-match**) e il push di ritorno (**cti-sighting-push**). Vittime ransomware nella supply chain (**ransomware-watch**). Leak e infostealer (**leak-exposure-monitor**). AbuseIPDB (**reputation-intel**). Import da altri scanner (**scanner-import**). |
| **Analisi e AI** | risk-score, finding-correlate (solo il run corrente), compliance-map, llm-triage, llm-router, agent | Percorsi d'attacco cross-run sul DB (**exposure-graph@builtin**). Cause radice (**llm-root-cause**). Probabilità di falso positivo (**fp-likelihood**). Rischio in euro (**fair-quant**). Workflow da linguaggio naturale (**nl-workflow-builder**). |
| **Automazione e ITSM** | notify, jira, github, servicenow (solo apertura), defectdojo, siem | Chiusura e riapertura dei ticket (**ticket-sync**). Human-in-the-loop (**approval-gate@builtin**). CMDB come fonte (**cmdb-import**). |
| **Governance** | findings-report, sla-breaches, finding-events, report PDF | Report al CISO con KPI di trend (**exec-brief**). Pacchetto di evidenze firmato ISO/NIS2/DORA/PCI (**evidence-pack@builtin**). |

---

## 3. Deduplica e decisioni trasversali

- **web-crawl**, presente in surface e in appsec, diventa un solo nodo di discovery puro, senza finding. Il rilevamento dei segreti (`exposed-secret`, `source-map`) passa a **js-secrets**, che legge `web-crawl.scripts`.
- **cloud-attack-path** confluisce in **exposure-graph@builtin**. Il built-in fa sia la modalità "run corrente", con l'ingresso `findings`, sia quella cross-run sul DB, e consuma le `relations` di k8s-audit e cspm-check.
- **secrets-manager-audit** diventa un modulo di **cspm-check** (`checks: [secrets.*]`), con autenticazione e iterazione delle region condivise, come suggerito dalla verifica.
- **posture-import** confluisce in **scanner-import**: un solo importer con adapter per formato (Nessus, Greenbone, Qualys, Burp, Prowler OCSF, kube-bench, kubescape, trivy-k8s, SARIF).
- **`shadow-asset`** ha un solo proprietario, **surface-scope**. cmdb-import fornisce l'inventario dichiarato e possiede soltanto `stale-ci`. Due proprietari dello stesso kind e della stessa chiave si contenderebbero l'ownership.
- **Kind dei segreti**: `js-secret` (bundle pubblico) e `code-secret` (repository e IaC: si unificano qui `code-secret` di repo-scan e `secret-leak` di iac-scan). La chiave è sempre `<regola>/.../<sha256(segreto)[:12]>` e la correlazione JS↔repo si fa sull'hash.
- **EOL**: `eol-software` (web) e `os-eol` (SMB, AD, SSH, WinRM) usano lo stesso client `plugins/eol` (endoflife.date v1 con cache e tabella embedded).
- **ransomware-cve** passa in **vuln-priority-intel** (`evidence.ransomware`). ransomware-watch tiene solo `ransomware-victim`.
- **exposed-panel** di web-screenshot è coperto da **auth-surface**. Lo screenshot resta una vista.
- **sbom-generate** parte solo con trivy, senza syft, e resta un produttore di artefatti, non un nuovo scanner.
- **reputation-intel** si implementa come estensione dei provider di `threat-intel` (AbuseIPDB), non come plugin separato. VirusTotal solo con chiave Premium.

---

## 4. Catalogo per tier

Legenda della riga "Fattibilità": ✅ verificata senza riserve; ⚠️ verificata con aggiustamenti vincolanti; ❗ vincolo di costo, licenza o sicurezza che decide il tier.

### 4.1 Tier "Subito" (potenziale alto, sforzo basso)

#### `surface-scope` · inventory · V5 C5 E2 · **P 12,5**
- **Cosa fa:** consolida in un elenco unico di nomi, IP e URL le uscite di subdomain-enum, cloud-inventory, netblock-recon, ct-monitor, internet-search-discovery e web-crawl, con provenienza e deduplica. Applica lo scope: suffissi di dominio, CIDR IPv4/IPv6, esclusioni prioritarie. Lo scope è obbligatorio: se è vuoto non esce nessuna Items.
- **I/O:** `sources`, `sources_b`, `sources_c:any` (schema findingkit), `inventory:inventory` opzionale → `host:host` (Items), `hosts`, `urls`, `out_of_scope`, `summary`, `findings`.
- **Finding:** `shadow-asset` (`name/<fqdn>` o `ip/<addr>`, fonti in `evidence.sources`), emesso solo se è collegato un inventario dichiarato e se tutti gli `expected_inputs` sono arrivati.
- **Fonte:** nessuna rete. findingkit, `findings.HostOf`, `plugins/cloudranges` per le etichette.
- **Catene:** `subdomain-enum + cloud-inventory + netblock-recon → collect → surface-scope → host → port-scan → tls-check → http-headers`; `surface-scope.findings → finding-events@builtin(new) → notify(slack)`; `cmdb-import.assets → surface-scope.inventory`.
- **Rischi/sandbox:** il rischio è scansionare IP di terzi (CDN, cloud condiviso), mitigato dallo scope obbligatorio. Un cap configurabile tiene l'uscita sotto le 1000 Items, con errore esplicito se lo si supera.
- **Fattibilità:** ✅. Tutti i nodi a monte restano permissivi e lo scope si applica solo qui.

#### `web-fingerprint` · webappscan · V5 C5 E2 · **P 12,5**
- **Cosa fa:** riconosce tecnologie, versioni, CDN e WAF da header, HTML, cookie, script e mmh3 della favicon. Ricava il CPE e incrocia l'EOL.
- **I/O:** `url:any` → `services` (schema banner-grab), `technologies`, `favicons`, `result`, `findings`.
- **Finding:** `web-technology` (info, `<tecnologia>`), `eol-software` (`<prodotto>/<ciclo>`; medium, oppure high se scaduto da più di un anno; mai senza versione).
- **Fonte:** projectdiscovery/wappalyzergo (MIT), endoflife.date API v1 (gratuita, beta), mmh3 implementato nel plugin.
- **Catene:** `surface-scope.urls → web-fingerprint.services → cve-lookup → kev-check → epss-score → risk-score → jira-ticket`; `web-fingerprint(WordPress) → filter → nuclei-scan(tag wordpress)`.
- **Rischi/sandbox:** poche GET via netguard. Le versioni dedotte sono imprecise, quindi `evidence.confidence`.
- **Fattibilità:** ⚠️. wappalyzergo non calcola mmh3 e non sempre restituisce il CPE, quindi servono una tabella interna e la verifica della licenza dei dati embedded (webappanalyzer è GPL-3.0). Usare solo endoflife v1, con cache.

#### `vuln-priority-intel` · transform (enricher) · V5 C5 E2 · **P 12,5**
- **Cosa fa:** per ogni CVE (`cve`, `package-vuln`, `scanner-vuln`, `vendor-advisory`) unisce CISA Vulnrichment (SSVC), CISA KEV `knownRansomwareCampaignUse` e VulnCheck KEV. Calcola la decisione SSVC (Track, Track*, Attend, Act) per asset.
- **I/O:** `findings`, `findings_b`, `findings_c` → `findings` (derivati), `decisions:prioritized`, `matched`, `unchecked`, `summary`.
- **Finding:** `ssvc` derivato (`<CVE-ID>`, `evidence.members`, `evidence.decision`, `evidence.ransomware`). Act corrisponde a critical, Attend a high.
- **Fonte:** cvelistV5/Vulnrichment (CC0, scaricati in bulk con cache), CISA KEV JSON, VulnCheck KEV (community, token `*_env`, attribuzione obbligatoria "Data: VulnCheck KEV").
- **Catene:** `nmap-scan → cve-lookup → vuln-priority-intel → finding-filter → notify(pagerduty, critical)`; `scanner-import + osv-lookup → vuln-priority-intel → risk-score → remediation-advisor`.
- **Rischi/sandbox:** flapping delle decisioni, gestito con chiave stabile e decisione in title ed evidence. Se una fonte fallisce, l'input va su `unchecked`. Non abbassa mai la severità.
- **Fattibilità:** ✅. Download giornaliero del backup VulnCheck invece di una query per CVE. SSVC "none" quando manca l'ADP.

#### `js-secrets` · webappscan · V5 C4 E2 · **P 10**
- **Cosa fa:** scarica la pagina, i bundle JS (stesso sito più CDN in allowlist) e le source map. Cerca segreti con le regole Betterleaks/gitleaks, usando l'entropia solo come filtro. Estrae endpoint e host interni.
- **I/O:** `url:any` (anche `web-crawl.scripts`) → `result`, `endpoints`, `hosts`, `findings`.
- **Finding:** `js-secret` (`<regola>/<sha256[:12]>`, valore mascherato, versione del ruleset in evidence), `source-map` (low, `sourcemap/<path>`).
- **Fonte:** regole Betterleaks (MIT, successore di gitleaks, che dal 2026 riceve solo patch) vendorizzate a una versione fissata, con NOTICE.
- **Catene:** `web-crawl.scripts → js-secrets → finding-filter → notify(pagerduty, high)`; `js-secrets.hosts → split → subdomain-takeover`; `js-secrets.endpoints → api-surface`.
- **Rischi/sandbox:** il plugin maneggia segreti veri, che non finiscono mai in key, title o log. Nessuna verifica attiva delle credenziali. Cap su byte e numero di script, anche per RLIMIT_DATA.
- **Fattibilità:** ✅. Script di rigenerazione delle regole, nessun fetch a runtime.

#### `ticket-sync` · alert · V5 C4 E2 · **P 10**
- **Cosa fa:** transizione, chiusura e riapertura dei ticket aperti da jira-ticket, servicenow-ticket e github-issue, con la stessa chiave di dedup e un commento di verifica. Non crea ticket.
- **I/O:** `resolved:findings`, `reopened`, `changed` (da finding-events) → `transitions`, `summary:report`.
- **Finding:** nessuno (sink).
- **Fonte:** Jira Cloud v3 / Data Center v2 (transitions), ServiceNow Table API, GitHub REST (`state_reason`), tramite consegna e netguard.
- **Catene:** `finding-events.resolved → ticket-sync(jira)`; `sla-breaches@builtin → servicenow-ticket` più `finding-events.resolved → ticket-sync(servicenow)`.
- **Rischi/sandbox:** una chiusura errata nasconde un problema. Si agisce solo su `resolved`, che richiede run SUCCESS e nodo proprietario eseguito. `dry_run` di default, `max_transitions`.
- **Fattibilità:** ✅. Transizioni per nome o categoria `done` (gli id cambiano per workflow). ServiceNow chiude a Resolved (6). Backoff su 429 con Retry-After. Idempotente. Non tocca i ticket chiusi a mano.

#### `web-crawl` · webappscan · V4 C5 E2 · **P 10**
- **Cosa fa:** crawler Go senza JS, confinato allo stesso host. Legge robots.txt (anche come fonte di path), sitemap e sitemap index gzip, link, form e script. Opzionalmente usa Wayback CDX.
- **I/O:** `url:any` → `page` (Items), `pages`, `scripts`, `forms`, `endpoints`, `count`.
- **Finding:** nessuno (discovery puro; i segreti sono di js-secrets).
- **Fonte:** target via netguard, golang.org/x/net/html. Wayback CDX gratuito ma con 429 aggressivi dal 2026, quindi spento di default e limitato a circa 20 richieste al minuto.
- **Catene:** `surface-scope.urls → web-crawl.page → http-headers + web-misconfig + http-exposure → collect → finding-correlate`; `web-crawl.forms → auth-surface`; `web-crawl.pages → change-watch → alert`.
- **Rischi/sandbox:** azioni via GET, mitigate con denylist logout/delete/unsubscribe, nessun submit e rate per host. I template di path (id, UUID e hash collassati) evitano l'esplosione delle Items: da 50 a 200 URL per template.
- **Fattibilità:** ✅.

#### `smb-audit` · scan · V5 C4 E2 · **P 10**
- **Cosa fa:** NEGOTIATE SMB1/2/3 e NTLMSSP CHALLENGE anonimi. Rileva SMBv1, firma non obbligatoria, cifratura assente, NetBIOS, dominio, FQDN e build. Sessione nulla opt-in solo su IPC$.
- **I/O:** `host:any` (o `open_ports` su 445/139) → `result:smbresult`, `hosts` (con hostname e build), `findings`.
- **Finding:** `smb` (`smb/v1`, `smb/signing-not-required`, …), `os-eol` (`os-eol/windows/<build>`).
- **Fonte:** MS-SMB2 e MS-NLMP (specifiche aperte). La tabella delle build si genera da endoflife.date al build e resta embedded come fallback.
- **Catene:** `port-scan(445,139) → smb-audit → finding-correlate(+llmnr = NTLM relay) → risk-score → jira-ticket`; `smb-audit.hosts → endpoint-coverage.discovered`.
- **Rischi/sandbox:** solo pacchetti conformi alle specifiche, throttling per host (alcuni NAS vanno in crash). Il dial passa da netguard.Dialer perché il plugin restituisce contenuto.
- **Fattibilità:** ⚠️. SMB1 va scritto a mano. NTLM non espone l'UBR, quindi si indica la "release", non il livello di patch.

#### `iac-scan` · scan · V4 C4 E2 · **P 8**
- **Cosa fa:** `trivy config` e `trivy repo` su Terraform, CloudFormation, K8s YAML, Helm e Dockerfile, più i segreti con output redatto.
- **I/O:** `source:any` (URL di un repo o archivio base64) → `result`, `misconfigs`, `findings`.
- **Finding:** `iac-misconfig` (`<check-id>/<file>/<resource>`; riga e commit solo in evidence), `code-secret`.
- **Fonte:** trivy 0.76.2 (Apache-2.0, già nel Dockerfile, check embedded, `--skip-check-update` offline). Checkov fuori dall'MVP.
- **Catene:** `iac-scan → sarif-export → github-issue`; `iac-scan + cspm-check → finding-correlate` (drift codice/runtime); `finding-events.resolved` quando il fix viene mergiato.
- **Rischi/sandbox:** trivy apre connessioni fuori da netguard, quindi `netguard.Verifica` su repo_url prima del lancio. Token via `GITHUB_TOKEN`/`GITLAB_TOKEN` env, mai in argv. Directory per run 0700 in /tmp.
- **Fattibilità:** ⚠️. Supply chain: trivy v0.69.4-0.69.6 compromessa (GHSA-69fq-xp46-6x23), quindi mantenere lo sha256 pinned e verificare la firma cosign al build. Bicep non è supportato (solo ARM JSON).

#### `cloudnative-exposure` · scan · V4 C4 E2 · **P 8**
- **Cosa fa:** fingerprint con sole GET di kube-apiserver anonimo, Dashboard/Headlamp, registry `/v2/_catalog`, Vault, Consul, Prometheus/Alertmanager, Grafana anonimo, Argo CD, Rancher, MinIO, Jaeger/Kiali, Traefik/Envoy admin, Ray.
- **I/O:** `target:any` → `result:cnexposure`, `findings`.
- **Finding:** `cloudnative-exposure` (`<service>/<check>`). kubelet, etcd e Docker API restano in db-exposure.
- **Fonte:** catalogo embedded (go:embed), con un test per firma.
- **Catene:** `cloud-inventory.asset → port-scan(web+6443,8200,8500,9090,5000) → cloudnative-exposure → notify(pagerduty)`; `k8s-audit.endpoints → cloudnative-exposure + db-exposure → finding-correlate`.
- **Rischi/sandbox:** niente POST e niente credenziali di default. Catalogo troncato a 50 nomi.
- **Fattibilità:** ✅. Dashboard e MinIO sono archiviati (2026) ma ci sono ancora istanze esposte. Documentare la sovrapposizione con nuclei: chiavi deterministiche, niente download di template.

#### `auth-surface` · webappscan · V4 C4 E2 · **P 8**
- **Cosa fa:** trova login e pannelli (catalogo curato di 200-500 path più i campi password da web-crawl). Controlla l'igiene senza autenticarsi: http, credenziali in GET, CSRF, segnali MFA/SSO. Decodifica i JWT senza verificarli.
- **I/O:** `url:any` → `result`, `logins`, `findings`.
- **Finding:** `auth-surface` (`login/<path>/<controllo>`, `admin/<prodotto>/exposed`), `jwt` (`<sorgente>/alg-<alg>`, `/no-exp`, …).
- **Fonte:** catalogo estratto da SecLists e nuclei-templates (MIT), con attribuzione.
- **Catene:** `auth-surface → finding-correlate(admin + cve sullo stesso asset) → risk-score → notify`; `auth-surface.logins → split → tls-deep`.
- **Rischi/sandbox:** nessun POST, nessun lockout. Rate limit e captcha sono solo dedotti, quindi riportati come info. Il token `token_env` non viene mai salvato in chiaro.
- **Fattibilità:** ✅.

#### `remote-access-audit` · scan · V4 C3 E2 · **P 6**
- **Cosa fa:** RDP (X.224 con NLA o Standard Security, certificato, NTLM via CredSSP), VNC (versione e tipi di sicurezza), Telnet (banner e IAC), X11 (solo il connection setup).
- **I/O:** `host:any` → `result`, `hosts`, `findings`.
- **Finding:** `remote-access` (`rdp/nla-not-required`, `vnc/no-auth`, `telnet/cleartext`, `x11/open-access`, …).
- **Fonte:** MS-RDPBCGR, MS-CSSP, RFC 6143, protocollo X11. Go puro.
- **Catene:** `port-scan(top100) → remote-access-audit → finding-correlate(+shodan-host) → risk-score → notify(pagerduty)`; `agent@builtin[port-scan, remote-access-audit, smb-audit]`.
- **Rischi/sandbox:** solo handshake, nessun login. Dial via netguard.
- **Fattibilità:** ✅. Riportare in evidence i codici di failure X.224 e i certificati self-signed o scaduti.

#### `oidc-audit` · webappscan · V4 C3 E2 · **P 6**
- **Cosa fa:** legge Discovery OIDC, RFC 8414, JWKS e metadata SAML. Controlla alg none o HS*, implicit e password grant, PKCE solo plain, endpoint http, chiavi RSA sotto 2048 bit, kid duplicati, RFC 9207, issuer.
- **I/O:** `url:any` → `result`, `jwks`, `findings`.
- **Finding:** `oauth-config` (`<issuer-host>/alg-none`, `/pkce-plain`, `/jwks-weak-key/<kid>`, …).
- **Fonte:** solo documenti pubblici, stdlib.
- **Catene:** `subdomain-enum → filter(sso|auth|login) → oidc-audit → notify`; `oidc-audit.jwks → change-watch → alert` (rotazione inattesa).
- **Rischi/sandbox:** netguard su ogni URL letto dai metadata, che possono essere ostili. Non registra mai client.
- **Fattibilità:** ⚠️. Calibrare la severità: un PKCE assente nei metadata vale info o low, HS* vale low, `none` vale high. Gestire gli issuer multi-tenant (Azure, Okta, Keycloak).

#### `dangling-dns` · scan · V4 C3 E2 · **P 6**
- **Cosa fa:** controlla A/AAAA verso IP cloud fuori inventario e irraggiungibili, NS lame o con dominio non registrato, MX verso domini scaduti. Produce solo evidenze.
- **I/O:** `hosts:any`, `cloud_assets` (opzionale), `netblocks` → `result`, `findings`.
- **Finding:** `dangling-dns` (`a/<ip>`, `ns/<ns>`, `mx/<mx>`). NS non registrato è high. Il controllo A-cloud gira solo se è arrivato `cloud_assets`.
- **Fonte:** DNS, RDAP (bootstrap IANA), `plugins/cloudranges`, TCP 80/443 via netguard.
- **Catene:** `subdomain-enum(iterate=false) + cloud-inventory.assets → dangling-dns → finding-correlate → notify(pagerduty)`; `dns-audit + dangling-dns → finding-correlate` (catena NS takeover).
- **Rischi/sandbox:** nessuna registrazione o claim. Senza `cloud-inventory` la confidenza è bassa.
- **Fattibilità:** ⚠️. Va estratta prima `plugins/cloudranges`.

#### `lockfile-inventory` · inventory · V3 C4 E2 · **P 6**
- **Cosa fa:** fa il parsing di package-lock, yarn, pnpm, go.mod, requirements, poetry, Pipfile.lock, Cargo, composer, Gemfile, pom e NuGet e ne ricava purl.
- **I/O:** `files:any` → `packages:inventory`, `summary`.
- **Finding:** nessuno.
- **Fonte:** google/osv-scalibr (Apache-2.0) come libreria.
- **Catene:** `http-exposure → extract(path dei lockfile) → lockfile-inventory → osv-lookup → kev-check → notify`; `constant(URL raw) → lockfile-inventory → osv-lookup → vuln-priority-intel`.
- **Rischi/sandbox:** minimi, con limiti di dimensione.
- **Fattibilità:** ✅. Versioni `${property}` del pom marcate come non risolte. Origine (produzione, repo, mount) indicata per ogni item. Il parser è condiviso con repo-scan.

#### `exec-brief` · transform · V4 C3 E2 · **P 6**
- **Cosa fa:** report mensile in HTML e PDF con nuovi contro risolti, MTTR per severità, aderenza SLA, backlog per owner, top rischi e copertura. La narrativa LLM è opzionale.
- **I/O:** `events:findingevents`, `sla:slasummary`, `summary:reportsummary`, `risk:riskassets` opzionale → `html`, `attachment`, `report`, `kpi`.
- **Finding:** nessuno (vista).
- **Fonte:** porte interne. LLM con `*_env`, che riceve solo aggregati numerici.
- **Catene:** `findings-report@builtin(compare_days=30).result + sla-breaches@builtin.result + finding-events.result → exec-brief → notify(email)`; `exec-brief.kpi → siem-forward(HEC)`.
- **Rischi/sandbox:** l'LLM non deve inventare numeri: controllo di grounding e fallback a un template deterministico.
- **Fattibilità:** ✅. PDF con go-pdf/fpdf (MIT), Noto Sans, sotto 10MiB.

### 4.2 Tier "Prossimo trimestre"

#### `scanner-import` · inventory · V5 C5 E3 · **P 8,3**
- **Cosa fa:** normalizza in findings i report di Nessus, Greenbone, Qualys e Burp (VM e DAST) e quelli di Prowler OCSF, kube-bench, kubescape e trivy-k8s (postura), più SARIF generico.
- **I/O:** `report:any` → `findings`, `native:findings`, `summary`, `assets`.
- **Finding:** `scanner-vuln` (`<source>/<plugin_id>`, `evidence.cves`), `k8s-misconfig`, `cloud-misconfig`, `node-benchmark` (`cis-<id>`). `cve` e `open-port` nativi solo con `map_native` opt-in, perché l'ownership passerebbe all'importer.
- **Fonte:** file esportati. Pull API solo da Tenable VM/.sc, Greenbone GMP e Qualys v2. Nessus Pro non ha API, quindi solo file. ScoutSuite è legacy (JS-wrapped) e Falco va escluso (eventi, non postura).
- **Catene:** `http(export) → scanner-import → kev-check → epss-score → vuln-priority-intel → risk-score → jira-ticket`; `scanner-import + cve-lookup → finding-correlate(findings_b)`; `scanner-import.assets → split → tls-check`.
- **Rischi/sandbox:** XML difensivo (niente entità esterne, streaming, 64MiB). Redazione di cookie e token negli export Burp. Niente findings se il report è parziale rispetto a `expected_scope`. Massimo 10000 finding.
- **Fattibilità:** ✅. Il nodo `http` non porta segreti (vedi §6). Fixture golden per ogni versione di formato.

#### `cmdb-import` (+ `asset-meta-sync@builtin`) · inventory · V5 C5 E3 · **P 8,3**
- **Cosa fa:** importa asset da NetBox, ServiceNow CMDB, LDAP/AD e CSV con owner, criticità, tag e ambiente. Itera sui target e riconcilia. Il sink built-in scrive in `asset_meta`.
- **I/O:** sorgente; `discovered`, `reach` opzionali → `host:host` (Items), `hosts`, `assets:inventory`, `meta`, `findings`, `summary`.
- **Finding:** `stale-ci` (`cmdb/stale/<id>`, solo dopo N assenze consecutive). Lo `shadow-asset` resta a surface-scope.
- **Fonte:** NetBox REST (token `nbt_` Bearer oppure il legacy `Token`), ServiceNow Table API (paginazione, `sysparm_fields`), go-ldap (MIT, paged-results control 1.2.840.113556.1.4.319).
- **Catene:** `cmdb-import.host → port-scan → nmap-scan → cve-lookup → risk-score`; `cmdb-import.assets → surface-scope.inventory`; `cmdb-import.meta → asset-meta-sync@builtin` (così finding-events e sla-breaches portano owner e criticità reali).
- **Rischi/sandbox:** account in sola lettura, `*_env`, LDAP con TLS. La CMDB fornisce target ma non autorizza nulla. Massimo 1000 Items.
- **Fattibilità:** ✅. Richiede il nuovo sink built-in (§6).

#### `api-surface` · webappscan · V5 C4 E3 · **P 6,7**
- **Cosa fa:** trova e legge le specifiche OpenAPI/Swagger e gli endpoint GraphQL. Segnala operazioni senza securitySchemes, server in http o di staging, introspection, IDE esposti. Probe GET/HEAD opt-in sulle operazioni senza parametri.
- **I/O:** `url:any` → `result`, `operations`, `spec`, `findings`.
- **Finding:** `api-exposure` (`spec/<path>`, `op-unauth/<METHOD>/<template>`, `graphql/introspection`, …).
- **Fonte:** kin-openapi (MIT, OpenAPI 2→3 tramite openapi2conv), query `__schema`.
- **Catene:** `http-exposure → api-surface → finding-correlate(spec + op-unauth) → notify`; `js-secrets.endpoints → api-surface`; `api-surface.spec → zap-baseline.spec`; `api-surface → compliance-map(OWASP API)`.
- **Rischi/sandbox:** `$ref` esterni disattivati (SSRF, YAML bomb). I `servers` fuori scope si segnalano ma non si contattano. Probe spento di default.
- **Fattibilità:** ✅.

#### `ssh-host-inventory` · inventory · V5 C4 E3 · **P 6,7**
- **Cosa fa:** inventario autenticato con un set fisso di comandi in sola lettura: os-release, pacchetti dpkg/rpm/apk, listener, aggiornamenti di sicurezza, reboot-required, `sshd -T` (solo con sudo -n opt-in).
- **I/O:** `host:any` (itera) → `packages:inventory`, `listening:portlist`, `facts`, `findings`.
- **Finding:** `host-config` (`os-eol`, `reboot-required`, `security-updates-pending`, `sshd/permit-root-login`, …).
- **Fonte:** golang.org/x/crypto/ssh (BSD-3), endoflife.date con cache e tabella embedded.
- **Catene:** `ssh-host-inventory.packages → osv-lookup → kev-check → vuln-priority-intel → risk-score → jira-ticket` (chiude il gap rpm); `ssh-host-inventory.listening + port-scan.open_ports → expect → alert` (drift del firewall).
- **Rischi/sandbox:** host key obbligatoria (niente TOFU). Comandi nel binario e nessuna esecuzione da config, altrimenti chi modifica un workflow otterrebbe una shell. Fallback `/proc/net/tcp` se manca `ss`.
- **Fattibilità:** ✅. Ecosistema OSV con la versione della distribuzione (es. `Debian:12`).

#### `ad-ldap-audit` · scan · V5 C4 E3 · **P 6,7**
- **Cosa fa:** rootDSE e bind anonimo senza credenziali. Con un account in sola lettura su LDAPS/StartTLS: password policy e PSO, krbtgt, MachineAccountQuota, account stantii, preauth disabilitata, delega non vincolata, gruppi privilegiati, LAPS (solo gli attributi di scadenza).
- **I/O:** `domain:any` → `result`, `computers`, `identities:inventory`, `findings`.
- **Finding:** `identity` (`ldap/anonymous-search`, `ad/krbtgt-age`, `ad/account/<sam>/…`), `os-eol`.
- **Fonte:** go-ldap v3 (MIT), gokrb5 (Apache-2.0) per GSSAPI.
- **Catene:** `ad-ldap-audit → compliance-map → remediation-advisor → markdown-report`; `breach-check + ad-ldap-audit.identities → finding-correlate → risk-score`; `ad-ldap-audit.computers → endpoint-coverage.computers`.
- **Rischi/sandbox:** niente Kerberoasting né AS-REP. Bind in chiaro rifiutato. `aggregate_accounts` per il GDPR. Paginazione.
- **Fattibilità:** ⚠️. I PSO non leggibili valgono "sconosciuto", non "conforme". Molti DC impongono signing e channel binding.

#### `endpoint-coverage` · diff · V5 C4 E3 · **P 6,7**
- **Cosa fa:** confronta i dispositivi EDR/MDM con gli host scoperti. Segnala agenti mancanti, stantii, obsoleti o disattivati e dispositivi non conformi.
- **I/O:** `discovered:any` (obbligatorio), `computers` → `result`, `uncovered`, `covered`, `findings`.
- **Finding:** `endpoint-coverage` (`edr/missing`, `edr/stale`, `mdm/noncompliant`, …).
- **Fonte:** in fasi: Defender for Endpoint (circa 100 chiamate/min) e Intune con una sola app Entra, poi CrowdStrike (region configurabile), SentinelOne e Jamf (`/api/v1/computers-inventory`). Licenze del cliente.
- **Catene:** `smb-audit.hosts → endpoint-coverage ← ad-ldap-audit.computers`; `endpoint-coverage.uncovered → split → nmap-scan → cve-lookup → kev-check`; `+ smb/v1 → finding-correlate → servicenow-ticket`.
- **Rischi/sandbox:** solo scope di lettura, niente azioni di isolamento. Findings solo con paginazione completa su tutti i provider. I match incerti vanno separati, non marcati "non protetti".
- **Fattibilità:** ✅.

#### `edge-shield` · scan · V4 C4 E3 · **P 5,3**
- **Cosa fa:** riconosce CDN e WAF (header, CNAME, range) e verifica l'origin raggiungibile direttamente su IP candidati del sistema (SNI e Host del dominio, confronto SPKI e hash del body normalizzato).
- **I/O:** `hosts`, `origins` → `result`, `protected`, `unprotected` (si attiva solo se non vuoto), `findings`.
- **Finding:** `edge-exposure` (`origin-bypass/<ip>`, `no-waf`, `mixed-edge/<provider>`).
- **Fonte:** range Cloudflare, Fastly e CloudFront (pubblici), Azure FD (ServiceTags settimanale), Imperva (API o fallback). Akamai solo via CNAME e header, perché non pubblica i range.
- **Catene:** `subdomain-enum → edge-shield.unprotected → nuclei-scan → notify` (scansione pesante solo sugli host non protetti); `cloud-inventory.hosts → edge-shield.origins → finding-correlate → risk-score`.
- **Rischi/sandbox:** nessuna tecnica di bypass, solo richieste lecite. Gli IP candidati passano lo scope netguard.
- **Fattibilità:** ⚠️. Dipende da `plugins/cloudranges`.

#### `netblock-recon` · inventory · V4 C4 E3 · **P 5,3**
- **Cosa fa:** parte da ASN, CIDR o organizzazione. Ricava i prefissi annunciati, i blocchi RDAP, i PTR su blocchi piccoli e i SAN TLS con un solo handshake, ed etichetta il provider cloud.
- **I/O:** `seeds:any` → `hosts` (Items), `ips`, `names`, `prefixes`, `result`, `findings`.
- **Finding:** `netblock-asset` (info, `ip/<addr>`).
- **Fonte:** RIPEstat (gratuito, al massimo 8 richieste concorrenti, `sourceapp`), RDAP dei RIR, range cloud.
- **Catene:** `netblock-recon.names → surface-scope → port-scan → nmap-scan → cve-lookup`; `netblock-recon.findings → finding-events(new/resolved) → markdown-report "delta IP"`.
- **Rischi/sandbox:** un ASN sbagliato porta su IP di terzi, quindi l'uscita va sempre a surface-scope. PTR fino a /22 di default.
- **Fattibilità:** ⚠️. La ricerca per nome dell'organizzazione è solo un suggerimento per una persona. Lo scraping del link Azure va fatto con fallback.

#### `csaf-advisory` · scan · V4 C4 E3 · **P 5,3**
- **Cosa fa:** scarica le advisory CSAF 2.0 (aggregatore BSI, Siemens, Cisco, Red Hat, SUSE, Schneider) e le confronta con l'inventario (CPE, purl, liste manuali OT). Produce regole VEX per finding-filter.
- **I/O:** `inventory:any` → `findings`, `advisories`, `vex_rules:rules`, `summary`.
- **Finding:** `vendor-advisory` (`<publisher>/<tracking_id>`, `evidence.match_confidence`).
- **Fonte:** feed pubblici firmati OpenPGP, libreria gocsaf/csaf (Apache-2.0/MIT), download incrementale via changes.csv.
- **Catene:** `nmap-scan.services → csaf-advisory → vuln-priority-intel → jira-ticket`; `sbom-import → csaf-advisory.vex_rules → finding-filter ← osv-lookup.findings → notify`.
- **Rischi/sandbox:** falsi positivi sui range di versioni, quindi i match a bassa confidenza escono come info. Il VEX è opt-in.
- **Fattibilità:** ✅. Serve l'estensione di `enrich.CVEDi` (§6).

#### `registry-audit` · inventory · V4 C4 E3 · **P 5,3**
- **Cosa fa:** elenca repository e tag dei registry OCI e segnala visibilità pubblica, tag mutabili e scan-on-push spento.
- **I/O:** `registry:any` → `image` (Items), `images`, `summary`, `findings`.
- **Finding:** `registry-misconfig` (`<check>/<repository>`).
- **Fonte:** adapter ECR (SigV4), GAR, ACR, Harbor, GHCR più un adapter v2 generico. `_catalog` non basta (Docker Hub non lo supporta). go-containerregistry.
- **Catene:** `registry-audit.image → container-scan → kev-check → collect → risk-score → notify`; `registry-audit.images + k8s-audit.images → merge → expect → alert` (shadow image).
- **Rischi/sandbox:** solo manifest, niente layer. Ultimi N tag per repo.
- **Fattibilità:** ✅.

#### `ct-monitor` · scan · V4 C3 E2 · **P 6**
- **Cosa fa:** monitora i certificati emessi per i domini propri. Controlla la CA ammessa e il CAA secondo RFC 8659, i wildcard inattesi e i nomi nuovi.
- **I/O:** `domain:any` → `certs`, `new_names`, `result`, `findings`.
- **Finding:** `ct-certificate` (`<issuer-ski>/<serial>`).
- **Fonte:** SSLMate CT Search API come fonte primaria (tier gratuito di 10 query full-domain all'ora, cursore `after=`). crt.sh come fallback, a non più di una richiesta ogni 12 s.
- **Catene:** `cron 15min: ct-monitor → finding-events(new, ≥medium) → notify(pagerduty)`; `ct-monitor.new_names → surface-scope`.
- **Rischi/sandbox:** se la query fallisce non si emettono findings. La ricerca globale per brand richiede il tail completo del log ed è esclusa dalla v1.
- **Fattibilità:** ⚠️. Il cursore richiede uno **stato persistente del plugin** (§6). Con un cron frequente servono pochi domini o una chiave a pagamento. Per questo è in questo tier e non in "Subito".

#### `lookalike-domains` · scan · V4 C3 E2 · **P 6**
- **Cosa fa:** permutazioni in stile dnstwist (typo, IDN, bitsquatting, TLD) reimplementate in Go, risoluzione A/MX/NS, RDAP, somiglianza del contenuto opzionale.
- **I/O:** `domain:any` → `domains`, `lookalike:host`, `result`, `findings`.
- **Finding:** `lookalike-domain` (`<punycode>`). MX e registrazione recente valgono high.
- **Fonte:** algoritmi dnstwist (Apache-2.0, NOTICE), RDAP (ccTLD parziali).
- **Catene:** `lookalike-domains.domains → threat-intel + dnsbl-check → finding-correlate → notify(teams)`; `→ finding-events(new) → jira-ticket` (takedown).
- **Rischi/sandbox:** la GET verso siti potenzialmente malevoli passa da netguard, con size cap. Rate sul resolver. Rilevamento delle wildcard.
- **Fattibilità:** ✅. Per la somiglianza usare simhash/TLSH, non un hash esatto.

#### `lan-discovery` · scan · V4 C4 E2 · **P 8** (declassato per i vincoli di rete)
- **Cosa fa:** NBNS NBSTAT unicast, mDNS/DNS-SD, SSDP e descrittore UPnP, WS-Discovery. Ascolto passivo opt-in di LLMNR, NBT-NS e mDNS.
- **I/O:** `host:any` → `devices`, `hosts`, `services`, `result`, `findings`.
- **Finding:** `lan-service` (`llmnr/query-emitted`, `upnp/igd-exposed`, …).
- **Fonte:** RFC 6762/6763, RFC 1002, UPnP, WS-Discovery. miekg/dns.
- **Catene:** `lan-discovery + smb-audit → finding-correlate(Responder → relay) → notify(pagerduty)`; `lan-discovery.services → cve-lookup`; `lan-discovery.devices → printer-bmc-audit`.
- **Rischi/sandbox:** nessuna risposta falsificata. Il descrittore UPnP si scarica solo da IP in scope.
- **Fattibilità:** ❗. Funziona solo sul segmento L2 dello scanner. L'ascolto su 137/138 richiede `CAP_NET_BIND_SERVICE`, che oggi non è concedibile per singolo plugin (§6). La v1 è attiva unicast, il passivo arriva dopo.

#### `tls-deep` · scan · V4 C3 E3 · **P 4**
- **Cosa fa:** enumera le suite per versione, l'ordine del server e JARM. STARTTLS (SMTP, IMAP, POP3, FTP, LDAP, PostgreSQL) e TLS implicito su 465, 990, 993, 995, 636. Revoca CRL-first. Tutti gli indirizzi A/AAAA.
- **I/O:** `host:any` → `result`, `jarm`, `findings`.
- **Finding:** `tls-cipher` (`<porta>/<versione>/<suite>`), `tls-revocation`, `tls-protocol` (STARTTLS).
- **Fonte:** zmap/zcrypto (Apache-2.0) per le suite legacy, JARM (BSD-3).
- **Catene:** `cloud-inventory.hosts → split → tls-deep → compliance-map(PCI 4.2) → defectdojo-push`; `tls-deep.jarm → change-watch → alert`.
- **Rischi/sandbox:** circa 100 handshake per IP, con cap per IP per non attivare l'IDS. Niente findings se l'enumerazione è parziale.
- **Fattibilità:** ⚠️. **Eliminata la "lista JARM C2 abuse.ch"**, che non esiste. Al suo posto c'è opzionalmente lo SHA1 del certificato contro SSLBL. L'OCSP assente non è più una debolezza (Let's Encrypt ha spento OCSP nel 2025): vale info solo se l'AIA contiene un URL OCSP.

#### `image-trust` · scan · V4 C3 E3 · **P 4**
- **Cosa fa:** verifica firma cosign (keyless o chiave), SLSA provenance, pinning per digest ed EOL dell'immagine base.
- **I/O:** `image:any` → `result`, `findings`.
- **Finding:** `image-trust` (`unsigned`, `signature-identity-mismatch`, `no-provenance`, `mutable-tag/<tag>`, `base-eol/<distro>`).
- **Fonte:** sigstore-go (Apache-2.0, TUF root embedded), go-containerregistry (API referrers più fallback `.sig`), endoflife.date.
- **Catene:** `k8s-audit.images → image-trust → finding-correlate(unsigned + privileged + KEV)`; `registry-audit → image-trust + container-scan → collect → risk-score`.
- **Rischi/sandbox:** un errore di rete produce zero findings, non "unsigned".
- **Fattibilità:** ✅. L'EOL è best-effort perché l'API è in beta.

#### `sbom-generate` · inventory · V3 C3 E2 · **P 4,5**
- **Cosa fa:** SBOM CycloneDX 1.6 o SPDX con trivy, come allegato e come inventario. Policy di licenza opzionale.
- **I/O:** `subject:any` → `sbom`, `packages:inventory`, `attachment`, `summary`, `findings` (solo con `license_policy`).
- **Finding:** `license-policy` (`<spdx-id>/<purl-senza-versione>`).
- **Catene:** `registry-audit.image → sbom-generate → osv-lookup`; `sbom-generate.attachment → notify(email)` (consegna NIS2/CRA).
- **Rischi/sandbox:** `netguard.Verifica` sul registry prima di trivy.
- **Fattibilità:** ✅. Solo trivy, syft eventualmente più avanti. Il valore marginale sulle CVE è basso: il punto è l'artefatto.

#### `printer-bmc-audit` · scan · V3 C3 E2 · **P 4,5**
- **Cosa fa:** IPMI Get Channel Auth Capabilities, Redfish service root, IPP get-printer-attributes, PJL `INFO ID`.
- **I/O:** `host:any` → `devices`, `services`, `result`, `findings`.
- **Finding:** `bmc` (`ipmi/v1.5-enabled`, `ipmi/anonymous-login-enabled`, `ipmi/rakp-exposure`, …), `printer` (`raw-9100-open`, …).
- **Catene:** `lan-discovery.devices → printer-bmc-audit → cve-lookup → kev-check`; `snmp-check + printer-bmc-audit → finding-correlate`.
- **Rischi/sandbox:** **niente RAKP** (CVE-2013-4786, sarebbe credential harvesting) e niente login con cipher 0. Concorrenza 1 per BMC.
- **Fattibilità:** ✅.

#### `cti-ioc-match` · scan · V4 C3 E3 · **P 4**
- **Cosa fa:** scarica IOC da MISP, OpenCTI o TAXII 2.1 e li confronta con IP, CNAME, fingerprint dei certificati e banner del sistema.
- **I/O:** `findings`, `assets` → `findings`, `iocs`, `matched`, `summary`.
- **Finding:** `ioc-match` (`<platform>/<type>/<valore>`).
- **Fonte:** istanze proprie o di un ISAC. Client HTTP minimali.
- **Catene:** `cloud-inventory.hosts → split → tls-check → collect → cti-ioc-match → notify(pagerduty)`; `+ subdomain-takeover → finding-correlate`.
- **Rischi/sandbox:** `tlp_max` (niente TLP:RED), cap di 200k IOC. Esclusione dei range CDN per i falsi positivi.
- **Fattibilità:** ✅. Solo pattern STIX semplici. Preferire JA4/JARM a JA3.

#### `ransomware-watch` · scan · V4 C3 E2 · **P 6** (con chiave PRO)
- **Cosa fa:** cerca menzioni di dominio, ragione sociale e fornitori sui leak site tramite aggregatori.
- **I/O:** `domain:any` → `findings`, `victims`, `summary`.
- **Finding:** `ransomware-victim` (`<source>/<group>/<post>`). Il match fuzzy esce come info, quello esatto sul dominio come critical.
- **Fonte:** ❗ ransomware.live **API PRO** (chiave gratuita, uso aziendale consentito). La v2 è "personal use only". RansomLook (dati CC BY) come fallback.
- **Catene:** `import-inventory(domini fornitori) → ransomware-watch → finding-events(new) → notify(email procurement)`.
- **Rischi/sandbox:** solo metadati, niente Tor e niente download.
- **Fattibilità:** ⚠️.

#### `llm-root-cause` · llm · V4 C3 E3 · **P 4**
- **Cosa fa:** cluster deterministici per ancora (pacchetto, CVE, configurazione, owner). L'LLM scrive solo titolo e spiegazione.
- **I/O:** `findings`, `findings_b`, `findings_c` → `clusters:issues`, `report`, `findings`.
- **Finding:** `root-cause` (`<anchor-type>/<valore>`).
- **Catene:** `container-scan + osv-lookup → llm-root-cause → jira-ticket` (un ticket per cluster) `→ ticket-sync`.
- **Rischi/sandbox:** l'identità resta in codice. Delimitatori nonce. Cache per chiave più hash dei membri.
- **Fattibilità:** ✅.

#### `evidence-pack@builtin` · builtin · V5 C3 E3 · **P 5**
- **Cosa fa:** ZIP per audit con PDF di sintesi, CSV dei controlli, storico, rischi accettati, aderenza SLA, run e copertura. Manifest SHA-256 firmato ed25519. Aggiunge la mappatura DORA (art. 8-10, 24-25).
- **I/O:** `compliance:report` opzionale → `attachment`, `report`, `result`.
- **Catene:** `cron trimestrale: evidence-pack@builtin(nis2, 90d) → notify(email CISO)`.
- **Rischi/sandbox:** evidence a 2KiB, destinatari scelti da un admin. È supporto all'audit, non una certificazione.
- **Fattibilità:** ⚠️. Chiave di firma dedicata o separata per dominio rispetto alle firme dei plugin. Niente testi ISO copiati. PCI DSS 4.0.1.

#### `nl-workflow-builder@builtin` · funzione della console · V4 C5 E3 · **P 6,7**
- **Cosa fa:** traduce una richiesta in una bozza di grafo e cron, la valida con il validatore DAG e dei tipi e fa da 1 a 2 round di riparazione. Non salva e non esegue.
- **Fonte:** endpoint LLM delle Settings, structured output con enum degli id installati, fallback a JSON mode.
- **Rischi:** target solo espliciti, salvataggio con ruolo editor, segreti solo come nomi `*_env`.
- **Fattibilità:** ✅. Abbassa la barriera d'ingresso delle ricette in §5.

### 4.3 Tier "Strategici" (valore alto, sforzo alto)

#### `k8s-audit` · scan · V5 C5 E4 · **P 6,25**
- **Cosa fa:** audit in sola lettura di RBAC, pod e workload, NetworkPolicy, PSA e Service esposti. Esporta immagini, endpoint, nodi e `relations`.
- **I/O:** `cluster:any` → `result`, `images` (Items), `endpoints`, `nodes`, `relations`, `findings`.
- **Finding:** `k8s-misconfig` (`<check>/<ns>/<kind>/<name>[/<container>]`, asset `k8s://<cluster>`).
- **Fonte:** API Kubernetes, k8s.io/api con un client sottile (Apache-2.0). Una ClusterRole custom (view più RBAC) nella documentazione.
- **Catene:** `k8s-audit.images → container-scan → kev-check → vuln-priority-intel → risk-score → notify`; `k8s-audit.endpoints → split → port-scan → tls-check`; `k8s-audit.nodes → db-exposure`; `→ compliance-map(CIS K8s)`.
- **Rischi/sandbox:** **mai** get o list sui secrets. Niente exec plugin nel kubeconfig, quindi su EKS e GKE serve un token statico. Paginazione. Un 403 significa nessun finding per quel controllo.
- **Fattibilità:** ✅.

#### `exposure-graph@builtin` (assorbe `cloud-attack-path`) · builtin · V5 C5 E4 · **P 6,25**
- **Cosa fa:** grafo asset → servizio → vulnerabilità, IOC e leak, cross-run e cross-workflow dal DB con `asset_meta` e triage, più le `relations` del run. Calcola percorsi dall'internet verso i crown jewel.
- **I/O:** sorgente, oppure `findings` opzionale → `findings`, `graph`, `paths:issues`, `result`.
- **Finding:** `attack-path` (`<entry-fp>/<target-fp>`, `evidence.members`, `evidence.hops`).
- **Catene:** `cron: exposure-graph@builtin → finding-filter → jira-ticket` (un ticket per percorso); `→ llm-triage → notify(email)`.
- **Rischi/sandbox:** esplosione combinatoria (max_depth ≤4, max_paths, timeout, template fissi all'inizio). RBAC sui workflow letti.
- **Fattibilità:** ⚠️. Richiede lo **schema degli archi** condiviso (§6) e la materializzazione dopo ogni run.

#### `cspm-check` (con modulo secrets) · scan · V5 C4 E4 · **P 5**
- **Cosa fa:** da 15 a 20 controlli CIS ad alto segnale per provider, a partire da AWS: credential report IAM, security group e NSG su porte di amministrazione, logging, cifratura, snapshot pubblici, ACL di storage. Il modulo `secrets.*` copre rotazione, policy pubbliche, purge protection e rotazione KMS.
- **I/O:** `account:any` → `result`, `exposed`, `relations`, `findings`.
- **Finding:** `cloud-misconfig` (`<check>/<region>/<resource>`), `secrets-posture`.
- **Fonte:** API native con SecurityAudit, Reader o viewer più securityReviewer. Riusa SigV4 e OAuth2 di cloud-inventory. Prowler e Steampipe non si integrano: i loro output passano da scanner-import.
- **Catene:** `cspm-check.exposed → split → port-scan → ssh-audit → finding-correlate` (misconfig confermato da raggiungibilità reale); `→ compliance-map → servicenow-ticket → ticket-sync`.
- **Rischi/sandbox:** mai GetSecretValue o Decrypt. Si saltano le chiavi KMS AWS-managed e quelle asimmetriche. Backoff sul throttling.
- **Fattibilità:** ✅. Il rischio vero è la manutenzione.

#### `approval-gate@builtin` · builtin · V5 C4 E4 · **P 5**
- **Cosa fa:** mette il run in pausa finché qualcuno approva o rifiuta, ed emette su `approved`, `rejected` e `decision`.
- **Fonte:** Slack Block Kit (HMAC, Socket Mode per installazioni on-prem). **Teams**: i connector O365 sono dismessi da maggio 2026 e Action.Submit non funziona senza bot, quindi si usano card con Action.OpenUrl verso link firmati monouso, con bot opzionale. **Opsgenie** chiude il 5 aprile 2027, quindi Jira Service Management Ops o PagerDuty.
- **Catene:** `remediation-pr(dry_run) → approval-gate → remediation-pr(apply)`; `cmdb-import.meta → approval-gate → asset-meta-sync@builtin`.
- **Fattibilità:** ⚠️. **Cambia il motore**: serve lo stato WAITING persistito, oltre l'ora per run e il FLOW_NODE_TIMEOUT. Pagina di approvazione nella console come fallback. RBAC su chi approva.

#### `remediation-pr` · alert · V4 C3 E4 · **P 3**
- **Cosa fa:** PR in bozza con il bump di manifest (go.mod, package.json, requirements, pom) e patch IaC da template revisionati. Non fa mai merge.
- **Fonte:** GitHub Git Data API o GitLab commits API, con token fine-grained in allowlist di repo.
- **Rischi/sandbox:** i lockfile non si rigenerano senza il package manager: lo fa la CI, e la PR lo dichiara. Solo patch e minor. Massimo `max_prs`, dedup per branch derivato dal fingerprint.
- **Fattibilità:** ⚠️. Ha senso solo con approval-gate.

#### `winrm-inventory` · inventory · V4 C4 E4 · **P 4**
- **Cosa fa:** CIM fisso su HTTPS 5986: build e UBR, hotfix, software, Defender, firewall, BitLocker, LSA, WDigest. CVE dal FixedBuild di MSRC CVRF.
- **Finding:** `package-vuln` (`windows/<release>/<CVE>`, compatibile con CVEDi e quindi con kev, epss ed exploit-intel senza modifiche), `host-config`, `os-eol`.
- **Fonte:** masterzen/winrm (Apache-2.0), MSRC CVRF v3 (gratuita, indice mensile in cache), gokrb5.
- **Catene:** `ad-ldap-audit.computers → split → winrm-inventory → kev-check → vuln-priority-intel → risk-score → sla-breaches → notify`.
- **Fattibilità:** ⚠️. Il mapping UBR→CVE è complesso (fallback sulla supersedence dei KB). Senza admin locale, Defender e BitLocker risultano "sconosciuto".

#### `zap-baseline` · webappscan · V4 C3 E4 · **P 3**
- **Cosa fa:** ZAP in baseline con l'Automation Framework (spider, passiveScan-wait, import OpenAPI, report JSON). Niente active scan.
- **Finding:** `dast-alert` (`<zap-id>/<path-template>`).
- **Fonte:** ZAP 2.17 (Apache-2.0, Java 17+), versione e add-on pinnati, `-addonupdate off`, daemon su 127.0.0.1 con API key casuale. L'AJAX spider è un layer opzionale (+300MB).
- **Rischi/sandbox:** il traffico di ZAP aggira netguard, quindi serve un **proxy netguard** (§6). Profilo Docker obbligatorio (2048MiB, 600s). Circa +400MB all'immagine.
- **Fattibilità:** ⚠️.

#### `repo-scan` · scan · V4 C4 E3 · **P 5,3**
- **Cosa fa:** clone shallow (`--filter=blob:limit`) e Betterleaks sulla storia limitata. SAST con opengrep e rule pack con licenza adatta. Lockfile tramite il parser di lockfile-inventory.
- **Finding:** `code-secret`, `sast` (`<repo>/<rule>/<file>/<hash snippet>`).
- **Fonte:** Betterleaks (MIT), opengrep (LGPL-2.1, binario esterno), git.
- **Rischi/sandbox:** hook disattivati, solo https, token via GIT_ASKPASS. ❗ **Le regole Semgrep Registry (Semgrep Rules License v1.0) non si possono distribuire** in un prodotto commerciale o SaaS. opengrep-rules è archiviato dal novembre 2025. Solo pack permissivi o AGPL, oppure montati dall'operatore. Per questo è strategico e non "Prossimo".
- **Catene:** `repo-scan + js-secrets → finding-correlate` (stesso hash = segreto in produzione, critical); `repo-scan.packages → osv-lookup → vuln-priority-intel`.

### 4.4 Tier "Da valutare" (rischio, costo o fonte incerta)

| Plugin | P | Perché è qui | Condizione per promuoverlo |
|---|---|---|---|
| `internet-search-discovery` (Shodan, Censys) | 8 teorico | ❗ Nessun tier gratuito utilizzabile per la ricerca. Shodan per uso commerciale parte da Freelancer a 69 $/mese, Censys da Starter. | Un cliente con chiavi proprie (BYOK). Budget di crediti per run, uscita solo verso surface-scope. |
| `leak-exposure-monitor` (IntelX, Hudson Rock, GitHub code) | 4 | ❗ GDPR e DPIA. Hudson Rock gratuito non ufficiale, LeakCheck a pagamento, IntelX limitato. | Partire da GitHub code search (gratuito) più HIBP già presente. Solo conteggi e metadati. |
| `web-screenshot` | 2,25 | Chromium esegue JS non fidato, aggira netguard senza proxy, +150-300MB, RLIMIT insufficienti. | Proxy netguard disponibile (§6), rootfs opzionale, profilo Docker. |
| `ot-identify` | 4 | La sicurezza dei PLC è il vincolo principale. DNP3 e IEC-104 attivi esclusi. | Modalità "fragile" (solo TCP connect), opt-in per target, finestre concordate. CVE via CSAF in seguito. |
| `reputation-intel` | 4,5 | Si sovrappone a threat-intel e dnsbl. VirusTotal Public vieta l'uso aziendale, Talos non ha API. | Implementarlo come provider AbuseIPDB di `threat-intel`. VirusTotal solo con chiave Premium. |
| `cti-sighting-push` | 3 | Rischio di esfiltrazione verso un MISP arbitrario (stessa classe di S6). | Allowlist di base_url legata al segreto, `dry_run` di default, TLP obbligatorio, allowlist di kind. |
| `fp-likelihood` | 3 | Può nascondere un vero positivo dalle notifiche, e i plugin non vedono il triage. | Bundle in cache del Debian tracker, Ubuntu OSV e Red Hat VEX. Solo proposta di triage. |
| `fair-quant` | 2,7 | Rischio di precisione finta. EPSS non è una frequenza annua. Combinabilità bassa. | Tabella di magnitudine fornita dal cliente. "FAIR-inspired", sempre con P10-P90. |

---

## 5. Ricette end-to-end

Ogni ricetta è costruita come workflow in `test/recipes_test.go` e creata con
`POST /api/workflows`, con la stessa validazione della console; il test
controlla anche i cicli come li esegue l'engine. Tre regole valgono per
tutte:

- un nodo che itera (`surface-scope`, `subdomain-enum`, `cmdb-import`,
  `cloud-inventory`, `registry-audit`, `k8s-audit` e `web-crawl` con
  `iterate` di default, `split`) manda a valle **solo** la porta degli
  elementi, e tutto ciò che sta a valle gira nel ciclo fino a `collect`. Per
  usarne anche le liste (`hosts`, `urls`, `meta`, `relations`, `findings`)
  serve `iterate=false`, e `split` dove si vuole il giro;
- `finding-events@builtin`, `approval-gate@builtin` e i nodi con stato
  persistente (`ct-monitor`, `exec-brief`) stanno fuori dai cicli;
  `finding-events` non ha bisogno di ingressi: gira a fine run e vede tutto
  il run;
- una porta di ingresso riceve un valore solo: i rami si uniscono con
  `findings_b`/`findings_c` (e `expected_inputs`) o con `merge` (fino a sei
  ingressi), mai con più edge sulla stessa porta.

**R1. EASM continuo con allarme sul nuovo** (SOC, team infrastruttura)
```
subdomain-enum(iterate=false).subdomains ─a┐
netblock-recon.names ─────────────────────b┤
cloud-inventory(iterate=false).hosts ─────c┼→ merge → surface-scope(iterate=false).sources
ct-monitor.new_names ─────────────────────d┘          ↑ inventory ← cmdb-import(iterate=false).assets
surface-scope.hosts → split → port-scan → banner-grab ;  split → tls-check
surface-scope.urls → split → web-crawl ─page→ web-fingerprint ─services→ cve-lookup
                                        → vuln-priority-intel → risk-score
surface-scope.findings → finding-events@builtin(min_severity=medium) ─new→ notify(slack)
```
Scopre, filtra per scope, scansiona e avvisa sul nuovo (shadow asset, certificati, tecnologie EOL), con lo scope in un solo punto.

**R2. Patch management threat-informed** (IT ops, vulnerability manager)
```
cmdb-import(iterate=false).meta → asset-meta-sync@builtin
cmdb-import.hosts → split → ssh-host-inventory.packages → osv-lookup → collect
  → kev-check → epss-score → exploit-intel ─────────────────────────findings──┐
ad-ldap-audit.computers → split → winrm-inventory.software → osv-lookup → collect
  → kev-check → epss-score → exploit-intel ───────────────────────findings_b──┴→ vuln-priority-intel(expected_inputs=2) → risk-score
sla-breaches@builtin → jira-ticket ;  finding-events.resolved → ticket-sync(jira)
```
Prioritizza le patch con KEV, SSVC e ransomware e la criticità reale dalla CMDB (via asset-meta-sync), con apertura e chiusura automatiche dei ticket. Una catena di arricchimento per ramo: un arricchitore con due rami uniti a monte farebbe risolvere i finding del ramo che non arriva.

**R3. Postura cloud verificata fino al ticket** (cloud security, platform)
```
cspm-check.exposed → split → port-scan ─result→ ssh-audit → collect ─findings──┐
cloud-inventory(iterate=false).assets → dangling-dns ───────────findings_b─────┼→ finding-correlate(expected_inputs=3) → servicenow-ticket
cspm-check.findings ────────────────────────────────────────────findings_c─────┘
gli stessi tre rami → compliance-map(CIS, NIS2) ;  finding-events.resolved → ticket-sync
```
Separa il misconfig teorico da quello raggiungibile e porta meno falsi positivi nell'ITSM. compliance-map riceve i finding degli scanner, non le `correlation` (che come kind derivato ignora).

**R4. Supply chain dal repository alla PR** (AppSec, sviluppo)
```
repo-scan.packages / lockfile-inventory → osv-lookup → kev-check → vuln-priority-intel
  ─matched→ remediation-pr(dry_run) ─plan→ approval-gate@builtin ─approved→ remediation-pr(apply).plan
iac-scan.findings → sarif-export + github-issue ;  repo-scan + js-secrets → finding-correlate (segreto in produzione)
```
remediation-pr vuole i finding `package-vuln`: sono su `matched` di vuln-priority-intel, mentre `findings` porta i derivati `ssvc`.

**R5. Dal cluster alla CVE sfruttata** (platform, SRE)
```
k8s-audit(iterate=false).images → split → container-scan → kev-check → collect ─b┐
                                        → image-trust ─────────────── collect ─c┤
k8s-audit.findings ──────────────────────────────────────────────────────────a┴→ merge → exposure-graph@builtin.findings
k8s-audit.relations ─────────────────────────────────────────────────────────────────→ exposure-graph@builtin.relations
exposure-graph.findings → notify(pagerduty)
k8s-audit.images → expect.actual ;  registry-audit(iterate=false).images → expect.expected  (shadow image) ─drift→ alert
```
Risponde alla domanda "in produzione girano immagini non firmate con CVE KEV dietro un LoadBalancer pubblico?". Con `iterate` acceso k8s-audit manderebbe a valle solo `image`, e `relations` non arriverebbe mai a exposure-graph.

**R6. Web e API in profondità** (AppSec, pentest interno)
```
subdomain-enum(iterate=false) → surface-scope(iterate=false).urls → split (un giro per sito):
  http-headers + web-misconfig + auth-surface(pages ← web-crawl(iterate=false).pages)
  + js-secrets ─endpoints→ api-surface ─spec→ zap-baseline  → merge (6 ingressi) → collect ──┐
surface-scope.hosts → edge-shield.unprotected → split → nuclei-scan → collect ┐              │
oidc-audit (host sso/auth) ───────────────────────────────────────────────── merge ────────┼→ finding-correlate → risk-score → jira-ticket
```
risk-score riceve i finding dei rami e le `correlation` di finding-correlate.

**R7. Rete interna Windows e copertura EDR** (team infrastruttura, SOC)
```
ad-ldap-audit.computers → split → port-scan(445,139,3389,5900) → smb-audit + remote-access-audit → merge → collect ┐
smb-audit.hosts → collect → endpoint-coverage.discovered ← ad-ldap-audit.computers                                │
lan-discovery (llmnr, nbns) ───────────────────────────────────────────────────────────────────────────────────────┼→ finding-correlate(NTLM relay, accesso iniziale)
endpoint-coverage.uncovered → split → nmap-scan → cve-lookup → kev-check → collect ─────────────────────────────────┘
  → risk-score (rami + correlation) → servicenow-ticket
```

**R8. Consolidamento multi-scanner** (vulnerability management con Nessus o Qualys)
```
http(segreti *_env) → scanner-import.report ;  scanner-import.findings → finding-filter(rules ← csaf-advisory(vex).vex_rules)
finding-filter.kept → vuln-priority-intel → risk-score → jira-ticket ;  kept → defectdojo-push
finding-events.resolved → ticket-sync
```
Richiede la modalità pull di scanner-import, oppure il nodo `http` con segreti (§6).

**R9. Brand e igiene DNS** (security awareness, legal)
```
lookalike-domains ─findings─┐
ct-monitor ─────findings_b──┼→ finding-correlate → finding-events@builtin ─new→ notify(teams) + jira-ticket(project=LEGAL)
subdomain-enum(iterate=false).subdomains → dangling-dns + subdomain-takeover → merge ─findings_c┘
```

**R10. Governance mensile e audit** (CISO, compliance)
```
findings-report@builtin(compare_days=30).result → exec-brief.summary
sla-breaches@builtin.result → exec-brief.sla ;  finding-events.result → exec-brief.events
exec-brief.attachment → notify(email, attachment PDF)
cron trimestrale: evidence-pack@builtin(nis2|dora|pci) → notify(email)
```
evidence-pack legge dallo storico i finding `compliance` che compliance-map emette nei workflow di scansione (come in R3); in alternativa `compliance-map.report → evidence-pack.compliance` nello stesso workflow degli scanner. compliance-map da solo non ha finding da mappare.

**R11. Ciclo CTI** (SOC con MISP o ISAC)
```
cloud-inventory(iterate=false).hosts → split → tls-check → collect → cti-ioc-match → notify(pagerduty)
                                                                   → cti-sighting-push(dry_run, iocs + findings)  [Da valutare]
```

---

## 6. Evoluzioni della piattaforma richieste

**Librerie condivise (ondata 1)**
- `plugins/cloudranges`: AWS, GCP, Azure ServiceTags (scraping del link con fallback), Cloudflare, Fastly, Oracle. Cache con TTL e snapshot embedded. La usano surface-scope, dangling-dns, netblock-recon ed edge-shield.
- `plugins/eol`: client endoflife.date v1 con cache, gestione dei redirect di slug e tabella embedded. La usano web-fingerprint, smb-audit, ad-ldap-audit, ssh e winrm-inventory e image-trust.
- `plugins/secretmask`: mascheramento, hash per le chiavi e versione del ruleset. La usano js-secrets, repo-scan, iac-scan, scanner-import (Burp) e leak-exposure-monitor.

**Contratto e modello dei finding**
- **Estensione di `enrich.CVEDi`** a `evidence.cves` per `scanner-vuln`, `vendor-advisory` e `ssvc`, così kev, epss ed exploit-intel si applicano da soli.
- **Schema `relations`** (src fingerprint, dst fingerprint, tipo) come porta convenzionale, per k8s-audit, cspm-check ed exposure-graph.
- Registrazione dei nuovi kind con la forma della chiave nel catalogo di `03-findings.md` (circa 35 kind nuovi).
- **Contesto `asset_meta` in sola lettura** per i plugin, come input opzionale iniettato dall'host: chiude il gap per cui risk-score prende la criticità dalla config.

**Engine**
- **Stato persistente per plugin** (KV per nodo e workflow, scritto dall'host): il cursore di ct-monitor, la cache di cloudranges e di CVRF, lo stato `stale-ci` dopo N assenze. Oggi /tmp è condiviso e non fidato.
- **Stato WAITING del run** con callback firmati: è il prerequisito di approval-gate.
- **Sink built-in `asset-meta-sync@builtin`**.
- Nodo **`http` con segreti `*_env`** legati a HostAmmesso: serve a R8, scanner-import, posture e Dependency-Track.
- **filter e list-ops con confronti numerici**, merge con più di 2 ingressi: servono a molte ricette (severity ≥, epss ≥).
- **Capability per singolo plugin** (es. `CAP_NET_BIND_SERVICE` solo per lan-discovery) invece di un PLUGIN_UID=0 globale.

**Sandbox e immagine**
- **Proxy netguard locale** per i binari esterni che fanno rete da soli: trivy repo, ZAP, Chromium. Oggi se ne verifica solo la destinazione.
- Nuovi stadi del Dockerfile con sha256 pinned: Betterleaks, opengrep (opzionale), ZAP più JRE (rootfs opzionale), Chromium headless (opzionale). Verifica della firma cosign di trivy.

**UI e documentazione**
- Rendering `graph` vero, non come json, per exposure-graph e api-surface.
- Pagina di approvazione, attribuzioni obbligatorie (VulnCheck KEV, RansomLook CC BY, NOTICE di dnstwist e Betterleaks).
- Correggere i documenti obsoleti: `risk-score.md` (internet-exposure è emesso da shodan-host), la sezione asset del README (l'instradamento per owner ora si fa con finding-events e list-ops), il paragrafo duplicato di `PLUGINS.md`, il "in lavorazione" in `03-findings.md`.

---

## 7. Roadmap in tre ondate

**Ondata 1, 0-3 mesi: superficie, web e chiusura del ciclo**
- Prerequisiti: `cloudranges`, `eol`, `secretmask`, correzione dei documenti.
- Plugin: surface-scope, web-crawl, web-fingerprint, js-secrets, auth-surface, oidc-audit, cloudnative-exposure, dangling-dns (dopo cloudranges), vuln-priority-intel, ticket-sync, smb-audit, remote-access-audit, iac-scan, lockfile-inventory, exec-brief.
- Ricette abilitate: R1 (senza ct-monitor e netblock), R6 parziale, R9 parziale, R10 (exec-brief).

**Ondata 2, 3-6 mesi: inventario autoritativo, rete interna, intelligence**
- Prerequisiti: stato persistente dei plugin, `asset-meta-sync@builtin`, nodo `http` con segreti, estensione di CVEDi, confronti numerici in filter e list-ops.
- Plugin: cmdb-import, scanner-import, api-surface, ssh-host-inventory, ad-ldap-audit, endpoint-coverage (prima Defender e Intune), tls-deep, edge-shield, netblock-recon, ct-monitor (dopo lo stato), lookalike-domains, lan-discovery (attivo), csaf-advisory (dopo CVEDi), cti-ioc-match, registry-audit, image-trust, sbom-generate, printer-bmc-audit, ransomware-watch, llm-root-cause, evidence-pack@builtin, nl-workflow-builder.
- Dipendenze: cmdb-import → asset-meta-sync. smb-audit, ad-ldap-audit → endpoint-coverage. lockfile-inventory → repo-scan.

**Ondata 3, 6-12 mesi: piattaforma di esposizione e automazione**
- Prerequisiti: schema `relations`, stato WAITING, proxy netguard, capability per plugin.
- Plugin: k8s-audit (che emette `relations`), cspm-check, exposure-graph@builtin (dopo k8s-audit e cspm), approval-gate@builtin, remediation-pr (dopo approval-gate), winrm-inventory, zap-baseline (dopo il proxy), repo-scan (dopo la scelta dei rule pack).
- Decisioni sul tier "Da valutare": web-screenshot (dopo il proxy), internet-search-discovery e leak-exposure-monitor (BYOK e DPIA), ot-identify (cliente pilota).
- Ricette abilitate: R3, R4, R5 complete, R7 con copertura EDR completa.

---

## 8. Fonti verificate

- crt.sh, rate limit: https://groups.google.com/g/crtsh/c/QXQFoy331pE · SSLMate CT Search API: https://sslmate.com/help/reference/ct_search_api_v1, https://sslmate.com/pricing/ct_search_api · certspotter: https://github.com/SSLMate/certspotter
- dnstwist: https://github.com/elceef/dnstwist · RDAP bootstrap: https://data.iana.org/rdap/dns.json
- RIPEstat: https://stat.ripe.net/docs/data_api · Range cloud: https://ip-ranges.amazonaws.com/ip-ranges.json, https://www.gstatic.com/ipranges/cloud.json, https://www.cloudflare.com/ips-v4, https://docs.oracle.com/iaas/tools/public_ip_ranges.json, https://www.microsoft.com/download/details.aspx?id=56519, https://api.fastly.com/public-ip-list
- gitleaks: https://github.com/gitleaks/gitleaks · Betterleaks: https://github.com/betterleaks/betterleaks · Wayback: https://wayback.readthedocs.io/en/latest/release-history.html, https://blog.archive.org/2026/09/15/an-update-on-wayback-machine-access/
- wappalyzergo: https://github.com/projectdiscovery/wappalyzergo · endoflife.date: https://endoflife.date/docs/api/v1/
- Shodan: https://account.shodan.io/billing · Censys: https://docs.censys.com/docs/data-access-tiers-entitlements, https://docs.censys.com/docs/platform-credits-free-starter
- kin-openapi: https://github.com/getkin/kin-openapi · SecLists: https://github.com/danielmiessler/SecLists · nuclei-templates: https://github.com/projectdiscovery/nuclei-templates
- JARM: https://github.com/salesforce/jarm · ZAP: https://github.com/zaproxy/zaproxy · opengrep: https://github.com/opengrep/opengrep
- Prowler: https://github.com/prowler-cloud/prowler · Steampipe: https://github.com/turbot/steampipe · Trivy advisory: https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23, https://www.aquasec.com/blog/trivy-supply-chain-attack/ · syft: https://github.com/anchore/syft · sigstore-go: https://github.com/sigstore/sigstore-go
- ScoutSuite: https://github.com/nccgroup/ScoutSuite · kube-bench: https://github.com/aquasecurity/kube-bench · kubescape: https://github.com/kubescape/kubescape
- MS-SMB2: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/ · MS-NLMP: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/ · go-ldap: https://github.com/go-ldap/ldap · masterzen/winrm: https://github.com/masterzen/winrm · MSRC CVRF: https://api.msrc.microsoft.com/cvrf/v3.0/updates · Jamf: https://developer.jamf.com/jamf-pro/docs/client-credentials · CISA CSAF: https://github.com/cisagov/CSAF
- VulnCheck KEV: https://docs.vulncheck.com/community/vulncheck-kev/attribution · CISA Vulnrichment: https://github.com/cisagov/vulnrichment · BSI CSAF aggregator: https://wid.cert-bund.de/.well-known/csaf-aggregator/aggregator.json
- VirusTotal: https://docs.virustotal.com/docs/public-vs-premium-api · AbuseIPDB: https://www.abuseipdb.com/pricing · Intelligence X: https://help.intelx.io/api/limits · ransomware.live: https://www.ransomware.live/api
- Teams connector: https://devblogs.microsoft.com/microsoft365dev/retirement-of-office-365-connectors-within-microsoft-teams/, https://learn.microsoft.com/en-us/answers/questions/1181611/how-can-i-send-adaptive-cards-with-action-submit-t · Opsgenie: https://www.atlassian.com/blog/announcements/evolution-of-it-operations · NetBox token: https://netboxlabs.com/docs/netbox/models/users/token
- Ubuntu OVAL: https://security-metadata.canonical.com/oval/ · Debian tracker: https://security-tracker.debian.org/tracker/data/json
