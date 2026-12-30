# checkmate plugin roadmap

> Status: proposal, 26 November 2026 (branch `feature/plugin-orchestrator`).
> It builds on the current system map (`docs/PLUGINS.md`, `docs/plugins/*.md`, `docs/plugin-dev/*`, `docs/SECURITY.md`) and on the feasibility checks done for each idea: licenses, costs, ToS, rate limits, sandbox constraints.
> The ideas come from six domains (external surface, appsec, cloud, internal network, intelligence, operations). After deduplication, **53 plugins** remain, with 4 merges.

**How to read the score.** Each plugin has three values: **V** (value, 1-5), **C** (combinability, 1-5) and **E** (effort, 1-5). Combinability measures how many existing plugins it chains with and how many new end-to-end capabilities it opens. The **potential** is `P = V × C / E`. Value was revised downward when the source is paid, the license is problematic, or the gain over what already exists is modest.

---

## 1. Executive summary

The 10 plugins with the highest potential are these.

1. **surface-scope** (P 12.5): it is the EASM glue. It unifies all discovery sources, applies scope in a single place, and emits `shadow-asset`. Without this node, no other discovery is safe to connect to the active scanners.
2. **web-fingerprint** (P 12.5): it brings the CVE chain (cve-lookup, KEV, EPSS) to the web application layer, which today is blind. It has the same `services` format as banner-grab.
3. **vuln-priority-intel** (P 12.5): it adds CISA SSVC, VulnCheck KEV, and the ransomware flag on top of kev and epss. It reuses `enrich` and costs little.
4. **js-secrets** (P 10): it finds secrets and source maps in public JavaScript, one of the most frequent causes of incidents. The hosts and endpoints it finds reopen discovery.
5. **ticket-sync** (P 10): it closes and reopens Jira, ServiceNow, and GitHub tickets based on `finding-events`. It covers the gap most cited by ITSM users.
6. **web-crawl** (P 10): it multiplies the existing web plugins, which today look at a single URL, by running them per page using Items.
7. **smb-audit** (P 10): it covers SMBv1, signing, NTLM info, and Windows EOL without credentials. It is the foundation of the whole "internal network" domain.
8. **scanner-import** (P 8.3): it imports Nessus, Greenbone, Qualys, Burp, Prowler, kube-bench, kubescape, and SARIF. It makes checkmate the consolidation plane: single lifecycle, SLA, and tickets.
9. **cmdb-import** with the `asset-meta-sync@builtin` sink (P 8.3): it makes NetBox, ServiceNow CMDB, and AD the source of scope, owner, and criticality.
10. **iac-scan** (P 8): it does shift-left with trivy, which is already in the image, and has minimal effort.

Breakdown by tier: **Now 15**, **Next quarter 22**, **Strategic 8**, **To evaluate 8**.

---

## 2. Capability map

| Area | Today | What the new plugins add |
|---|---|---|
| **External surface (EASM)** | subdomain-enum (crt.sh), cloud-inventory, port/nmap/banner, tls-check, dns-mail/audit, rdap, takeover (CNAME only) | Single scope and shadow assets (**surface-scope**). Discovery by IP space (**netblock-recon**). CT alerting (**ct-monitor**). Brand protection (**lookalike-domains**). Dangling NS/MX/A (**dangling-dns**). CDN/WAF and origin bypass (**edge-shield**). Paid passive discovery (**internet-search-discovery**). |
| **Web apps and APIs** | http-headers, http-exposure (fixed list), web-misconfig, nuclei (no OAST) | Per-page crawl (**web-crawl**). Technologies, CPE, and EOL (**web-fingerprint**). JS secrets (**js-secrets**). OpenAPI and GraphQL specs (**api-surface**). Logins, panels, and JWT (**auth-surface**). OIDC/SAML IdP (**oidc-audit**). Passive DAST (**zap-baseline**). Full TLS (**tls-deep**). Screenshots (**web-screenshot**). |
| **Cloud and containers** | cloud-inventory (public assets), container-scan (hand-written image), db-exposure | CIS posture and vault (**cspm-check**). Cluster (**k8s-audit**). Registry as inventory (**registry-audit**). Signing and provenance (**image-trust**). SBOM as artifact (**sbom-generate**). Cloud-native panels (**cloudnative-exposure**). IaC (**iac-scan**). |
| **Code and supply chain** | package-inventory (dpkg/apk), sbom-import, osv-lookup | Lockfiles for 10 ecosystems (**lockfile-inventory**). Secrets and SAST in repos (**repo-scan**). Vendor CSAF advisories and VEX (**csaf-advisory**). Fix PRs (**remediation-pr**). |
| **Internal network** | port-scan and nmap TCP-only, ssh-audit, snmp, ftp, ntp | SMB (**smb-audit**). RDP, VNC, Telnet, X11 (**remote-access-audit**). AD/LDAP (**ad-ldap-audit**). UDP and LLMNR (**lan-discovery**). Authenticated Linux inventory (**ssh-host-inventory**) and Windows (**winrm-inventory**). EDR/MDM coverage (**endpoint-coverage**). BMC and printers (**printer-bmc-audit**). OT (**ot-identify**). |
| **Intelligence** | kev, epss, exploit-intel, threat-intel, greynoise, shodan-host, dnsbl, asn, breach-check | SSVC and ransomware (**vuln-priority-intel**). MISP, OpenCTI, and TAXII IOCs (**cti-ioc-match**) and the push-back (**cti-sighting-push**). Ransomware victims in the supply chain (**ransomware-watch**). Leaks and infostealers (**leak-exposure-monitor**). AbuseIPDB (**reputation-intel**). Import from other scanners (**scanner-import**). |
| **Analysis and AI** | risk-score, finding-correlate (current run only), compliance-map, llm-triage, llm-router, agent | Cross-run attack paths on the DB (**exposure-graph@builtin**). Root causes (**llm-root-cause**). False-positive probability (**fp-likelihood**). Risk in euros (**fair-quant**). Natural-language workflows (**nl-workflow-builder**). |
| **Automation and ITSM** | notify, jira, github, servicenow (opening only), defectdojo, siem | Ticket closing and reopening (**ticket-sync**). Human-in-the-loop (**approval-gate@builtin**). CMDB as source (**cmdb-import**). |
| **Governance** | findings-report, sla-breaches, finding-events, PDF reports | CISO report with trend KPIs (**exec-brief**). Signed ISO/NIS2/DORA/PCI evidence package (**evidence-pack@builtin**). |

---

## 3. Deduplication and cross-cutting decisions

- **web-crawl**, present in both surface and appsec, becomes a single pure-discovery node, with no findings. Secret detection (`exposed-secret`, `source-map`) moves to **js-secrets**, which reads `web-crawl.scripts`.
- **cloud-attack-path** merges into **exposure-graph@builtin**. The built-in does both the "current run" mode, with the `findings` input, and the cross-run mode on the DB, and it consumes the `relations` from k8s-audit and cspm-check.
- **secrets-manager-audit** becomes a module of **cspm-check** (`checks: [secrets.*]`), with shared authentication and region iteration, as suggested by the feasibility check.
- **posture-import** merges into **scanner-import**: a single importer with a per-format adapter (Nessus, Greenbone, Qualys, Burp, Prowler OCSF, kube-bench, kubescape, trivy-k8s, SARIF).
- **`shadow-asset`** has a single owner, **surface-scope**. cmdb-import provides the declared inventory and owns only `stale-ci`. Two owners of the same kind and the same key would contend for ownership.
- **Secret kinds**: `js-secret` (public bundle) and `code-secret` (repository and IaC: `code-secret` from repo-scan and `secret-leak` from iac-scan are unified here). The key is always `<rule>/.../<sha256(secret)[:12]>` and the JS↔repo correlation is done on the hash.
- **EOL**: `eol-software` (web) and `os-eol` (SMB, AD, SSH, WinRM) use the same `plugins/eol` client (endoflife.date v1 with cache and embedded table).
- **ransomware-cve** moves into **vuln-priority-intel** (`evidence.ransomware`). ransomware-watch keeps only `ransomware-victim`.
- **exposed-panel** from web-screenshot is covered by **auth-surface**. The screenshot remains a view.
- **sbom-generate** starts with trivy only, without syft, and stays an artifact producer, not a new scanner.
- **reputation-intel** is implemented as an extension of the `threat-intel` providers (AbuseIPDB), not as a separate plugin. VirusTotal only with a Premium key.

---

## 4. Catalog by tier

Legend for the "Feasibility" line: ✅ verified without reservations; ⚠️ verified with binding adjustments; ❗ cost, license, or security constraint that decides the tier.

### 4.1 "Now" tier (high potential, low effort)

#### `surface-scope` · inventory · V5 C5 E2 · **P 12.5**
- **What it does:** consolidates the outputs of subdomain-enum, cloud-inventory, netblock-recon, ct-monitor, internet-search-discovery, and web-crawl into a single list of names, IPs, and URLs, with provenance and deduplication. It applies scope: domain suffixes, IPv4/IPv6 CIDRs, priority exclusions. Scope is mandatory: if it is empty, no Items are emitted.
- **I/O:** `sources`, `sources_b`, `sources_c:any` (findingkit schema), optional `inventory:inventory` → `host:host` (Items), `hosts`, `urls`, `out_of_scope`, `summary`, `findings`.
- **Finding:** `shadow-asset` (`name/<fqdn>` or `ip/<addr>`, sources in `evidence.sources`), emitted only if a declared inventory is connected and all `expected_inputs` have arrived.
- **Source:** no network. findingkit, `findings.HostOf`, `plugins/cloudranges` for the labels.
- **Chains:** `subdomain-enum + cloud-inventory + netblock-recon → collect → surface-scope → host → port-scan → tls-check → http-headers`; `surface-scope.findings → finding-events@builtin(new) → notify(slack)`; `cmdb-import.assets → surface-scope.inventory`.
- **Risks/sandbox:** the risk is scanning third-party IPs (CDN, shared cloud), mitigated by the mandatory scope. A configurable cap keeps the output below 1000 Items, with an explicit error if it is exceeded.
- **Feasibility:** ✅. All upstream nodes stay permissive and scope is applied only here.

#### `web-fingerprint` · webappscan · V5 C5 E2 · **P 12.5**
- **What it does:** recognizes technologies, versions, CDN, and WAF from headers, HTML, cookies, scripts, and the favicon mmh3. It derives the CPE and cross-references the EOL.
- **I/O:** `url:any` → `services` (banner-grab schema), `technologies`, `favicons`, `result`, `findings`.
- **Finding:** `web-technology` (info, `<technology>`), `eol-software` (`<product>/<cycle>`; medium, or high if expired for more than a year; never without a version).
- **Source:** projectdiscovery/wappalyzergo (MIT), endoflife.date API v1 (free, beta), mmh3 implemented in the plugin.
- **Chains:** `surface-scope.urls → web-fingerprint.services → cve-lookup → kev-check → epss-score → risk-score → jira-ticket`; `web-fingerprint(WordPress) → filter → nuclei-scan(tag wordpress)`.
- **Risks/sandbox:** a few GETs via netguard. The inferred versions are imprecise, hence `evidence.confidence`.
- **Feasibility:** ⚠️. wappalyzergo does not compute mmh3 and does not always return the CPE, so an internal table and a license check for the embedded data are needed (webappanalyzer is GPL-3.0). Use only endoflife v1, with cache.

#### `vuln-priority-intel` · transform (enricher) · V5 C5 E2 · **P 12.5**
- **What it does:** for each CVE (`cve`, `package-vuln`, `scanner-vuln`, `vendor-advisory`) it merges CISA Vulnrichment (SSVC), CISA KEV `knownRansomwareCampaignUse`, and VulnCheck KEV. It computes the SSVC decision (Track, Track*, Attend, Act) per asset.
- **I/O:** `findings`, `findings_b`, `findings_c` → `findings` (derived), `decisions:prioritized`, `matched`, `unchecked`, `summary`.
- **Finding:** derived `ssvc` (`<CVE-ID>`, `evidence.members`, `evidence.decision`, `evidence.ransomware`). Act maps to critical, Attend to high.
- **Source:** cvelistV5/Vulnrichment (CC0, downloaded in bulk with cache), CISA KEV JSON, VulnCheck KEV (community, `*_env` token, mandatory "Data: VulnCheck KEV" attribution).
- **Chains:** `nmap-scan → cve-lookup → vuln-priority-intel → finding-filter → notify(pagerduty, critical)`; `scanner-import + osv-lookup → vuln-priority-intel → risk-score → remediation-advisor`.
- **Risks/sandbox:** decision flapping, handled with a stable key and the decision in the title and evidence. If a source fails, the input goes to `unchecked`. It never lowers the severity.
- **Feasibility:** ✅. Daily download of the VulnCheck backup instead of a query per CVE. SSVC "none" when the ADP is missing.

#### `js-secrets` · webappscan · V5 C4 E2 · **P 10**
- **What it does:** downloads the page, the JS bundles (same site plus allowlisted CDNs), and the source maps. It looks for secrets with the Betterleaks/gitleaks rules, using entropy only as a filter. It extracts endpoints and internal hosts.
- **I/O:** `url:any` (also `web-crawl.scripts`) → `result`, `endpoints`, `hosts`, `findings`.
- **Finding:** `js-secret` (`<rule>/<sha256[:12]>`, masked value, ruleset version in evidence), `source-map` (low, `sourcemap/<path>`).
- **Source:** Betterleaks rules (MIT, successor to gitleaks, which from 2026 only receives patches) vendored at a pinned version, with NOTICE.
- **Chains:** `web-crawl.scripts → js-secrets → finding-filter → notify(pagerduty, high)`; `js-secrets.hosts → split → subdomain-takeover`; `js-secrets.endpoints → api-surface`.
- **Risks/sandbox:** the plugin handles real secrets, which never end up in the key, title, or logs. No active verification of credentials. Caps on bytes and number of scripts, also for RLIMIT_DATA.
- **Feasibility:** ✅. Rule-regeneration script, no fetch at runtime.

#### `ticket-sync` · alert · V5 C4 E2 · **P 10**
- **What it does:** transition, closing, and reopening of tickets opened by jira-ticket, servicenow-ticket, and github-issue, with the same dedup key and a verification comment. It does not create tickets.
- **I/O:** `resolved:findings`, `reopened`, `changed` (from finding-events) → `transitions`, `summary:report`.
- **Finding:** none (sink).
- **Source:** Jira Cloud v3 / Data Center v2 (transitions), ServiceNow Table API, GitHub REST (`state_reason`), via delivery and netguard.
- **Chains:** `finding-events.resolved → ticket-sync(jira)`; `sla-breaches@builtin → servicenow-ticket` plus `finding-events.resolved → ticket-sync(servicenow)`.
- **Risks/sandbox:** a wrong closure hides a problem. It acts only on `resolved`, which requires a SUCCESS run and the owner node to have run. `dry_run` by default, `max_transitions`.
- **Feasibility:** ✅. Transitions by name or `done` category (the ids change per workflow). ServiceNow closes to Resolved (6). Backoff on 429 with Retry-After. Idempotent. It never touches manually closed tickets.

#### `web-crawl` · webappscan · V4 C5 E2 · **P 10**
- **What it does:** a Go crawler without JS, confined to the same host. It reads robots.txt (also as a source of paths), sitemaps and gzip sitemap indexes, links, forms, and scripts. Optionally it uses Wayback CDX.
- **I/O:** `url:any` → `page` (Items), `pages`, `scripts`, `forms`, `endpoints`, `count`.
- **Finding:** none (pure discovery; secrets belong to js-secrets).
- **Source:** target via netguard, golang.org/x/net/html. Wayback CDX is free but with aggressive 429s from 2026, so it is off by default and limited to about 20 requests per minute.
- **Chains:** `surface-scope.urls → web-crawl.page → http-headers + web-misconfig + http-exposure → collect → finding-correlate`; `web-crawl.forms → auth-surface`; `web-crawl.pages → change-watch → alert`.
- **Risks/sandbox:** actions via GET, mitigated with a logout/delete/unsubscribe denylist, no submit, and a per-host rate. Path templates (collapsed id, UUID, and hash) avoid an Items explosion: from 50 to 200 URLs per template.
- **Feasibility:** ✅.

#### `smb-audit` · scan · V5 C4 E2 · **P 10**
- **What it does:** anonymous SMB1/2/3 NEGOTIATE and NTLMSSP CHALLENGE. It detects SMBv1, signing not required, no encryption, NetBIOS, domain, FQDN, and build. Null session is opt-in and only on IPC$.
- **I/O:** `host:any` (or `open_ports` on 445/139) → `result:smbresult`, `hosts` (with hostname and build), `findings`.
- **Finding:** `smb` (`smb/v1`, `smb/signing-not-required`, …), `os-eol` (`os-eol/windows/<build>`).
- **Source:** MS-SMB2 and MS-NLMP (open specifications). The build table is generated from endoflife.date at build time and remains embedded as a fallback.
- **Chains:** `port-scan(445,139) → smb-audit → finding-correlate(+llmnr = NTLM relay) → risk-score → jira-ticket`; `smb-audit.hosts → endpoint-coverage.discovered`.
- **Risks/sandbox:** only spec-compliant packets, per-host throttling (some NAS crash). The dial goes through netguard.Dialer because the plugin returns content.
- **Feasibility:** ⚠️. SMB1 has to be hand-written. NTLM does not expose the UBR, so the "release" is reported, not the patch level.

#### `iac-scan` · scan · V4 C4 E2 · **P 8**
- **What it does:** `trivy config` and `trivy repo` on Terraform, CloudFormation, K8s YAML, Helm, and Dockerfile, plus secrets with redacted output.
- **I/O:** `source:any` (a repo URL or a base64 archive) → `result`, `misconfigs`, `findings`.
- **Finding:** `iac-misconfig` (`<check-id>/<file>/<resource>`; line and commit only in evidence), `code-secret`.
- **Source:** trivy 0.76.2 (Apache-2.0, already in the Dockerfile, embedded checks, `--skip-check-update` offline). Checkov out of the MVP.
- **Chains:** `iac-scan → sarif-export → github-issue`; `iac-scan + cspm-check → finding-correlate` (code/runtime drift); `finding-events.resolved` when the fix is merged.
- **Risks/sandbox:** trivy opens connections outside netguard, so `netguard.Verify` on repo_url before launch. Token via `GITHUB_TOKEN`/`GITLAB_TOKEN` env, never in argv. Per-run directory 0700 in /tmp.
- **Feasibility:** ⚠️. Supply chain: trivy v0.69.4-0.69.6 compromised (GHSA-69fq-xp46-6x23), so keep the sha256 pinned and verify the cosign signature at build. Bicep is not supported (only ARM JSON).

#### `cloudnative-exposure` · scan · V4 C4 E2 · **P 8**
- **What it does:** GET-only fingerprint of anonymous kube-apiserver, Dashboard/Headlamp, registry `/v2/_catalog`, Vault, Consul, Prometheus/Alertmanager, anonymous Grafana, Argo CD, Rancher, MinIO, Jaeger/Kiali, Traefik/Envoy admin, Ray.
- **I/O:** `target:any` → `result:cnexposure`, `findings`.
- **Finding:** `cloudnative-exposure` (`<service>/<check>`). kubelet, etcd, and Docker API stay in db-exposure.
- **Source:** embedded catalog (go:embed), with a test for signature.
- **Chains:** `cloud-inventory.asset → port-scan(web+6443,8200,8500,9090,5000) → cloudnative-exposure → notify(pagerduty)`; `k8s-audit.endpoints → cloudnative-exposure + db-exposure → finding-correlate`.
- **Risks/sandbox:** no POST and no default credentials. Catalog truncated to 50 names.
- **Feasibility:** ✅. Dashboard and MinIO are archived (2026) but there are still exposed instances. Document the overlap with nuclei: deterministic keys, no template download.

#### `auth-surface` · webappscan · V4 C4 E2 · **P 8**
- **What it does:** finds logins and panels (a curated catalog of 200-500 paths plus password fields from web-crawl). It checks hygiene without authenticating: http, credentials in GET, CSRF, MFA/SSO signals. It decodes JWTs without verifying them.
- **I/O:** `url:any` → `result`, `logins`, `findings`.
- **Finding:** `auth-surface` (`login/<path>/<check>`, `admin/<product>/exposed`), `jwt` (`<source>/alg-<alg>`, `/no-exp`, …).
- **Source:** catalog extracted from SecLists and nuclei-templates (MIT), with attribution.
- **Chains:** `auth-surface → finding-correlate(admin + cve on the same asset) → risk-score → notify`; `auth-surface.logins → split → tls-deep`.
- **Risks/sandbox:** no POST, no lockout. Rate limiting and captcha are only inferred, so they are reported as info. The `token_env` token is never stored in plaintext.
- **Feasibility:** ✅.

#### `remote-access-audit` · scan · V4 C3 E2 · **P 6**
- **What it does:** RDP (X.224 with NLA or Standard Security, certificate, NTLM via CredSSP), VNC (version and security types), Telnet (banner and IAC), X11 (connection setup only).
- **I/O:** `host:any` → `result`, `hosts`, `findings`.
- **Finding:** `remote-access` (`rdp/nla-not-required`, `vnc/no-auth`, `telnet/cleartext`, `x11/open-access`, …).
- **Source:** MS-RDPBCGR, MS-CSSP, RFC 6143, X11 protocol. Pure Go.
- **Chains:** `port-scan(top100) → remote-access-audit → finding-correlate(+shodan-host) → risk-score → notify(pagerduty)`; `agent@builtin[port-scan, remote-access-audit, smb-audit]`.
- **Risks/sandbox:** handshake only, no login. Dial via netguard.
- **Feasibility:** ✅. Report in evidence the X.224 failure codes and the self-signed or expired certificates.

#### `oidc-audit` · webappscan · V4 C3 E2 · **P 6**
- **What it does:** reads OIDC Discovery, RFC 8414, JWKS, and SAML metadata. It checks for alg none or HS*, implicit and password grant, PKCE plain only, http endpoints, RSA keys below 2048 bits, duplicate kids, RFC 9207, issuer.
- **I/O:** `url:any` → `result`, `jwks`, `findings`.
- **Finding:** `oauth-config` (`<issuer-host>/alg-none`, `/pkce-plain`, `/jwks-weak-key/<kid>`, …).
- **Source:** public documents only, stdlib.
- **Chains:** `subdomain-enum → filter(sso|auth|login) → oidc-audit → notify`; `oidc-audit.jwks → change-watch → alert` (unexpected rotation).
- **Risks/sandbox:** netguard on every URL read from the metadata, which may be hostile. It never registers clients.
- **Feasibility:** ⚠️. Calibrate the severity: missing PKCE in the metadata is worth info or low, HS* is worth low, `none` is worth high. Handle multi-tenant issuers (Azure, Okta, Keycloak).

#### `dangling-dns` · scan · V4 C3 E2 · **P 6**
- **What it does:** checks A/AAAA pointing to cloud IPs outside the inventory and unreachable, lame NS or NS with an unregistered domain, MX pointing to expired domains. It produces evidence only.
- **I/O:** `hosts:any`, `cloud_assets` (optional), `netblocks` → `result`, `findings`.
- **Finding:** `dangling-dns` (`a/<ip>`, `ns/<ns>`, `mx/<mx>`). An unregistered NS is high. The A-cloud check runs only if `cloud_assets` has arrived.
- **Source:** DNS, RDAP (IANA bootstrap), `plugins/cloudranges`, TCP 80/443 via netguard.
- **Chains:** `subdomain-enum(iterate=false) + cloud-inventory.assets → dangling-dns → finding-correlate → notify(pagerduty)`; `dns-audit + dangling-dns → finding-correlate` (NS takeover chain).
- **Risks/sandbox:** no registration or claim. Without `cloud-inventory` the confidence is low.
- **Feasibility:** ⚠️. `plugins/cloudranges` must be extracted first.

#### `lockfile-inventory` · inventory · V3 C4 E2 · **P 6**
- **What it does:** parses package-lock, yarn, pnpm, go.mod, requirements, poetry, Pipfile.lock, Cargo, composer, Gemfile, pom, and NuGet and derives purls from them.
- **I/O:** `files:any` → `packages:inventory`, `summary`.
- **Finding:** none.
- **Source:** google/osv-scalibr (Apache-2.0) as a library.
- **Chains:** `http-exposure → extract(lockfile paths) → lockfile-inventory → osv-lookup → kev-check → notify`; `constant(raw URL) → lockfile-inventory → osv-lookup → vuln-priority-intel`.
- **Risks/sandbox:** minimal, with size limits.
- **Feasibility:** ✅. `${property}` versions in the pom are marked as unresolved. The origin (production, repo, mount) is indicated for each item. The parser is shared with repo-scan.

#### `exec-brief` · transform · V4 C3 E2 · **P 6**
- **What it does:** a monthly report in HTML and PDF with new vs. resolved, MTTR by severity, SLA adherence, backlog by owner, top risks, and coverage. The LLM narrative is optional.
- **I/O:** `events:findingevents`, `sla:slasummary`, `summary:reportsummary`, optional `risk:riskassets` → `html`, `attachment`, `report`, `kpi`.
- **Finding:** none (view).
- **Source:** internal ports. LLM with `*_env`, which receives only numeric aggregates.
- **Chains:** `findings-report@builtin(compare_days=30).result + sla-breaches@builtin.result + finding-events.result → exec-brief → notify(email)`; `exec-brief.kpi → siem-forward(HEC)`.
- **Risks/sandbox:** the LLM must not invent numbers: grounding check and fallback to a deterministic template.
- **Feasibility:** ✅. PDF with go-pdf/fpdf (MIT), Noto Sans, under 10MiB.

### 4.2 "Next quarter" tier

#### `scanner-import` · inventory · V5 C5 E3 · **P 8.3**
- **What it does:** normalizes into findings the reports from Nessus, Greenbone, Qualys, and Burp (VM and DAST) and those from Prowler OCSF, kube-bench, kubescape, and trivy-k8s (posture), plus generic SARIF.
- **I/O:** `report:any` → `findings`, `native:findings`, `summary`, `assets`.
- **Finding:** `scanner-vuln` (`<source>/<plugin_id>`, `evidence.cves`), `k8s-misconfig`, `cloud-misconfig`, `node-benchmark` (`cis-<id>`). Native `cve` and `open-port` only with opt-in `map_native`, because ownership would pass to the importer.
- **Source:** exported files. Pull API only from Tenable VM/.sc, Greenbone GMP, and Qualys v2. Nessus Pro has no API, so files only. ScoutSuite is legacy (JS-wrapped) and Falco must be excluded (events, not posture).
- **Chains:** `http(export) → scanner-import → kev-check → epss-score → vuln-priority-intel → risk-score → jira-ticket`; `scanner-import + cve-lookup → finding-correlate(findings_b)`; `scanner-import.assets → split → tls-check`.
- **Risks/sandbox:** defensive XML (no external entities, streaming, 64MiB). Redaction of cookies and tokens in Burp exports. No findings if the report is partial with respect to `expected_scope`. Maximum 10000 findings.
- **Feasibility:** ✅. The `http` node does not carry secrets (see §6). Golden fixtures for each format version.

#### `cmdb-import` (+ `asset-meta-sync@builtin`) · inventory · V5 C5 E3 · **P 8.3**
- **What it does:** imports assets from NetBox, ServiceNow CMDB, LDAP/AD, and CSV with owner, criticality, tags, and environment. It iterates over targets and reconciles. The built-in sink writes to `asset_meta`.
- **I/O:** source; optional `discovered`, `reach` → `host:host` (Items), `hosts`, `assets:inventory`, `meta`, `findings`, `summary`.
- **Finding:** `stale-ci` (`cmdb/stale/<id>`, only after N consecutive absences). The `shadow-asset` stays with surface-scope.
- **Source:** NetBox REST (`nbt_` Bearer token or the legacy `Token`), ServiceNow Table API (pagination, `sysparm_fields`), go-ldap (MIT, paged-results control 1.2.840.113556.1.4.319).
- **Chains:** `cmdb-import.host → port-scan → nmap-scan → cve-lookup → risk-score`; `cmdb-import.assets → surface-scope.inventory`; `cmdb-import.meta → asset-meta-sync@builtin` (so finding-events and sla-breaches carry the real owner and criticality).
- **Risks/sandbox:** read-only account, `*_env`, LDAP with TLS. The CMDB provides targets but authorizes nothing. Maximum 1000 Items.
- **Feasibility:** ✅. Requires the new built-in sink (§6).

#### `api-surface` · webappscan · V5 C4 E3 · **P 6.7**
- **What it does:** finds and reads OpenAPI/Swagger specs and GraphQL endpoints. It flags operations without securitySchemes, http or staging servers, introspection, exposed IDEs. Opt-in GET/HEAD probe on parameter-less operations.
- **I/O:** `url:any` → `result`, `operations`, `spec`, `findings`.
- **Finding:** `api-exposure` (`spec/<path>`, `op-unauth/<METHOD>/<template>`, `graphql/introspection`, …).
- **Source:** kin-openapi (MIT, OpenAPI 2→3 via openapi2conv), `__schema` query.
- **Chains:** `http-exposure → api-surface → finding-correlate(spec + op-unauth) → notify`; `js-secrets.endpoints → api-surface`; `api-surface.spec → zap-baseline.spec`; `api-surface → compliance-map(OWASP API)`.
- **Risks/sandbox:** external `$ref` disabled (SSRF, YAML bomb). Out-of-scope `servers` are flagged but not contacted. Probe off by default.
- **Feasibility:** ✅.

#### `ssh-host-inventory` · inventory · V5 C4 E3 · **P 6.7**
- **What it does:** authenticated inventory with a fixed set of read-only commands: os-release, dpkg/rpm/apk packages, listeners, security updates, reboot-required, `sshd -T` (only with opt-in sudo -n).
- **I/O:** `host:any` (iterates) → `packages:inventory`, `listening:portlist`, `facts`, `findings`.
- **Finding:** `host-config` (`os-eol`, `reboot-required`, `security-updates-pending`, `sshd/permit-root-login`, …).
- **Source:** golang.org/x/crypto/ssh (BSD-3), endoflife.date with cache and embedded table.
- **Chains:** `ssh-host-inventory.packages → osv-lookup → kev-check → vuln-priority-intel → risk-score → jira-ticket` (closes the rpm gap); `ssh-host-inventory.listening + port-scan.open_ports → expect → alert` (firewall drift).
- **Risks/sandbox:** host key mandatory (no TOFU). Commands in the binary and no execution from config, otherwise whoever edits a workflow would get a shell. `/proc/net/tcp` fallback if `ss` is missing.
- **Feasibility:** ✅. OSV ecosystem with the distribution version (e.g. `Debian:12`).

#### `ad-ldap-audit` · scan · V5 C4 E3 · **P 6.7**
- **What it does:** rootDSE and anonymous bind without credentials. With a read-only account over LDAPS/StartTLS: password policy and PSO, krbtgt, MachineAccountQuota, stale accounts, preauth disabled, unconstrained delegation, privileged groups, LAPS (only the expiry attributes).
- **I/O:** `domain:any` → `result`, `computers`, `identities:inventory`, `findings`.
- **Finding:** `identity` (`ldap/anonymous-search`, `ad/krbtgt-age`, `ad/account/<sam>/…`), `os-eol`.
- **Source:** go-ldap v3 (MIT), gokrb5 (Apache-2.0) for GSSAPI.
- **Chains:** `ad-ldap-audit → compliance-map → remediation-advisor → markdown-report`; `breach-check + ad-ldap-audit.identities → finding-correlate → risk-score`; `ad-ldap-audit.computers → endpoint-coverage.computers`.
- **Risks/sandbox:** no Kerberoasting or AS-REP. Cleartext bind rejected. `aggregate_accounts` for GDPR. Pagination.
- **Feasibility:** ⚠️. Unreadable PSOs are worth "unknown", not "compliant". Many DCs enforce signing and channel binding.

#### `endpoint-coverage` · diff · V5 C4 E3 · **P 6.7**
- **What it does:** compares EDR/MDM devices with the discovered hosts. It flags missing, stale, outdated, or disabled agents, and non-compliant devices.
- **I/O:** `discovered:any` (mandatory), `computers` → `result`, `uncovered`, `covered`, `findings`.
- **Finding:** `endpoint-coverage` (`edr/missing`, `edr/stale`, `mdm/noncompliant`, …).
- **Source:** in phases: Defender for Endpoint (about 100 calls/min) and Intune with a single Entra app, then CrowdStrike (configurable region), SentinelOne, and Jamf (`/api/v1/computers-inventory`). Customer licenses.
- **Chains:** `smb-audit.hosts → endpoint-coverage ← ad-ldap-audit.computers`; `endpoint-coverage.uncovered → split → nmap-scan → cve-lookup → kev-check`; `+ smb/v1 → finding-correlate → servicenow-ticket`.
- **Risks/sandbox:** read scope only, no isolation actions. Findings only with full pagination across all providers. Uncertain matches must be separated out, not marked "unprotected".
- **Feasibility:** ✅.

#### `edge-shield` · scan · V4 C4 E3 · **P 5.3**
- **What it does:** recognizes CDN and WAF (headers, CNAME, ranges) and checks whether the origin is directly reachable on candidate system IPs (domain SNI and Host, SPKI comparison and hash of the normalized body).
- **I/O:** `hosts`, `origins` → `result`, `protected`, `unprotected` (activates only if non-empty), `findings`.
- **Finding:** `edge-exposure` (`origin-bypass/<ip>`, `no-waf`, `mixed-edge/<provider>`).
- **Source:** Cloudflare, Fastly, and CloudFront ranges (public), Azure FD (weekly ServiceTags), Imperva (API or fallback). Akamai only via CNAME and headers, since it does not publish ranges.
- **Chains:** `subdomain-enum → edge-shield.unprotected → nuclei-scan → notify` (heavy scan only on unprotected hosts); `cloud-inventory.hosts → edge-shield.origins → finding-correlate → risk-score`.
- **Risks/sandbox:** no bypass techniques, only legitimate requests. The candidate IPs pass through netguard scope.
- **Feasibility:** ⚠️. Depends on `plugins/cloudranges`.

#### `netblock-recon` · inventory · V4 C4 E3 · **P 5.3**
- **What it does:** starts from an ASN, CIDR, or organization. It derives the announced prefixes, the RDAP blocks, PTRs on small blocks, and TLS SANs with a single handshake, and labels the cloud provider.
- **I/O:** `seeds:any` → `hosts` (Items), `ips`, `names`, `prefixes`, `result`, `findings`.
- **Finding:** `netblock-asset` (info, `ip/<addr>`).
- **Source:** RIPEstat (free, at most 8 concurrent requests, `sourceapp`), RIR RDAP, cloud ranges.
- **Chains:** `netblock-recon.names → surface-scope → port-scan → nmap-scan → cve-lookup`; `netblock-recon.findings → finding-events(new/resolved) → markdown-report "IP delta"`.
- **Risks/sandbox:** a wrong ASN leads to third-party IPs, so the output always goes to surface-scope. PTR up to /22 by default.
- **Feasibility:** ⚠️. Searching by organization name is only a suggestion for a human. Scraping the Azure link must be done with a fallback.

#### `csaf-advisory` · scan · V4 C4 E3 · **P 5.3**
- **What it does:** downloads CSAF 2.0 advisories (BSI aggregator, Siemens, Cisco, Red Hat, SUSE, Schneider) and matches them against the inventory (CPE, purl, manual OT lists). It produces VEX rules for finding-filter.
- **I/O:** `inventory:any` → `findings`, `advisories`, `vex_rules:rules`, `summary`.
- **Finding:** `vendor-advisory` (`<publisher>/<tracking_id>`, `evidence.match_confidence`).
- **Source:** OpenPGP-signed public feeds, gocsaf/csaf library (Apache-2.0/MIT), incremental download via changes.csv.
- **Chains:** `nmap-scan.services → csaf-advisory → vuln-priority-intel → jira-ticket`; `sbom-import → csaf-advisory.vex_rules → finding-filter ← osv-lookup.findings → notify`.
- **Risks/sandbox:** false positives on version ranges, so low-confidence matches come out as info. The VEX is opt-in.
- **Feasibility:** ✅. The `enrich.CVEDi` extension is needed (§6).

#### `registry-audit` · inventory · V4 C4 E3 · **P 5.3**
- **What it does:** lists repositories and tags of OCI registries and flags public visibility, mutable tags, and scan-on-push turned off.
- **I/O:** `registry:any` → `image` (Items), `images`, `summary`, `findings`.
- **Finding:** `registry-misconfig` (`<check>/<repository>`).
- **Source:** ECR (SigV4), GAR, ACR, Harbor, GHCR adapters plus a generic v2 adapter. `_catalog` is not enough (Docker Hub does not support it). go-containerregistry.
- **Chains:** `registry-audit.image → container-scan → kev-check → collect → risk-score → notify`; `registry-audit.images + k8s-audit.images → merge → expect → alert` (shadow image).
- **Risks/sandbox:** manifests only, no layers. Last N tags per repo.
- **Feasibility:** ✅.

#### `ct-monitor` · scan · V4 C3 E2 · **P 6**
- **What it does:** monitors the certificates issued for your own domains. It checks the allowed CA and the CAA per RFC 8659, unexpected wildcards, and new names.
- **I/O:** `domain:any` → `certs`, `new_names`, `result`, `findings`.
- **Finding:** `ct-certificate` (`<issuer-ski>/<serial>`).
- **Source:** SSLMate CT Search API as the primary source (free tier of 10 full-domain queries per hour, `after=` cursor). crt.sh as a fallback, at no more than one request every 12 s.
- **Chains:** `cron 15min: ct-monitor → finding-events(new, ≥medium) → notify(pagerduty)`; `ct-monitor.new_names → surface-scope`.
- **Risks/sandbox:** if the query fails no findings are emitted. The global brand search requires the full log tail and is excluded from v1.
- **Feasibility:** ⚠️. The cursor requires **persistent plugin state** (§6). With a frequent cron, few domains or a paid key are needed. That is why it is in this tier and not in "Now".

#### `lookalike-domains` · scan · V4 C3 E2 · **P 6**
- **What it does:** dnstwist-style permutations (typo, IDN, bitsquatting, TLD) reimplemented in Go, A/MX/NS resolution, RDAP, optional content similarity.
- **I/O:** `domain:any` → `domains`, `lookalike:host`, `result`, `findings`.
- **Finding:** `lookalike-domain` (`<punycode>`). MX and recent registration are worth high.
- **Source:** dnstwist algorithms (Apache-2.0, NOTICE), RDAP (partial ccTLDs).
- **Chains:** `lookalike-domains.domains → threat-intel + dnsbl-check → finding-correlate → notify(teams)`; `→ finding-events(new) → jira-ticket` (takedown).
- **Risks/sandbox:** the GET toward potentially malicious sites goes through netguard, with a size cap. Rate on the resolver. Wildcard detection.
- **Feasibility:** ✅. For similarity, use simhash/TLSH, not an exact hash.

#### `lan-discovery` · scan · V4 C4 E2 · **P 8** (downgraded due to network constraints)
- **What it does:** unicast NBNS NBSTAT, mDNS/DNS-SD, SSDP and UPnP descriptor, WS-Discovery. Opt-in passive listening on LLMNR, NBT-NS, and mDNS.
- **I/O:** `host:any` → `devices`, `hosts`, `services`, `result`, `findings`.
- **Finding:** `lan-service` (`llmnr/query-emitted`, `upnp/igd-exposed`, …).
- **Source:** RFC 6762/6763, RFC 1002, UPnP, WS-Discovery. miekg/dns.
- **Chains:** `lan-discovery + smb-audit → finding-correlate(Responder → relay) → notify(pagerduty)`; `lan-discovery.services → cve-lookup`; `lan-discovery.devices → printer-bmc-audit`.
- **Risks/sandbox:** no spoofed responses. The UPnP descriptor is downloaded only from in-scope IPs.
- **Feasibility:** ❗. It works only on the scanner's L2 segment. Listening on 137/138 requires `CAP_NET_BIND_SERVICE`, which today cannot be granted per plugin (§6). v1 is active unicast; passive comes later.

#### `tls-deep` · scan · V4 C3 E3 · **P 4**
- **What it does:** enumerates the suites per version, the server order, and JARM. STARTTLS (SMTP, IMAP, POP3, FTP, LDAP, PostgreSQL) and implicit TLS on 465, 990, 993, 995, 636. CRL-first revocation. All A/AAAA addresses.
- **I/O:** `host:any` → `result`, `jarm`, `findings`.
- **Finding:** `tls-cipher` (`<port>/<version>/<suite>`), `tls-revocation`, `tls-protocol` (STARTTLS).
- **Source:** zmap/zcrypto (Apache-2.0) for the legacy suites, JARM (BSD-3).
- **Chains:** `cloud-inventory.hosts → split → tls-deep → compliance-map(PCI 4.2) → defectdojo-push`; `tls-deep.jarm → change-watch → alert`.
- **Risks/sandbox:** about 100 handshakes per IP, with a per-IP cap to avoid triggering the IDS. No findings if the enumeration is partial.
- **Feasibility:** ⚠️. **The "JARM C2 abuse.ch list" has been removed**, as it does not exist. In its place there is optionally the certificate SHA1 against SSLBL. A missing OCSP is no longer a weakness (Let's Encrypt turned off OCSP in 2025): it is worth info only if the AIA contains an OCSP URL.

#### `image-trust` · scan · V4 C3 E3 · **P 4**
- **What it does:** verifies the cosign signature (keyless or key), SLSA provenance, digest pinning, and the base image EOL.
- **I/O:** `image:any` → `result`, `findings`.
- **Finding:** `image-trust` (`unsigned`, `signature-identity-mismatch`, `no-provenance`, `mutable-tag/<tag>`, `base-eol/<distro>`).
- **Source:** sigstore-go (Apache-2.0, embedded TUF root), go-containerregistry (referrers API plus `.sig` fallback), endoflife.date.
- **Chains:** `k8s-audit.images → image-trust → finding-correlate(unsigned + privileged + KEV)`; `registry-audit → image-trust + container-scan → collect → risk-score`.
- **Risks/sandbox:** a network error produces zero findings, not "unsigned".
- **Feasibility:** ✅. The EOL is best-effort because the API is in beta.

#### `sbom-generate` · inventory · V3 C3 E2 · **P 4.5**
- **What it does:** CycloneDX 1.6 or SPDX SBOM with trivy, as an attachment and as inventory. Optional license policy.
- **I/O:** `subject:any` → `sbom`, `packages:inventory`, `attachment`, `summary`, `findings` (only with `license_policy`).
- **Finding:** `license-policy` (`<spdx-id>/<purl-without-version>`).
- **Chains:** `registry-audit.image → sbom-generate → osv-lookup`; `sbom-generate.attachment → notify(email)` (NIS2/CRA delivery).
- **Risks/sandbox:** `netguard.Verify` on the registry before trivy.
- **Feasibility:** ✅. trivy only, syft possibly later. The marginal value on CVEs is low: the point is the artifact.

#### `printer-bmc-audit` · scan · V3 C3 E2 · **P 4.5**
- **What it does:** IPMI Get Channel Auth Capabilities, Redfish service root, IPP get-printer-attributes, PJL `INFO ID`.
- **I/O:** `host:any` → `devices`, `services`, `result`, `findings`.
- **Finding:** `bmc` (`ipmi/v1.5-enabled`, `ipmi/anonymous-login-enabled`, `ipmi/rakp-exposure`, …), `printer` (`raw-9100-open`, …).
- **Chains:** `lan-discovery.devices → printer-bmc-audit → cve-lookup → kev-check`; `snmp-check + printer-bmc-audit → finding-correlate`.
- **Risks/sandbox:** **no RAKP** (CVE-2013-4786, it would be credential harvesting) and no login with cipher 0. Concurrency 1 per BMC.
- **Feasibility:** ✅.

#### `cti-ioc-match` · scan · V4 C3 E3 · **P 4**
- **What it does:** downloads IOCs from MISP, OpenCTI, or TAXII 2.1 and matches them against the system's IPs, CNAMEs, certificate fingerprints, and banners.
- **I/O:** `findings`, `assets` → `findings`, `iocs`, `matched`, `summary`.
- **Finding:** `ioc-match` (`<platform>/<type>/<value>`).
- **Source:** own or ISAC instances. Minimal HTTP clients.
- **Chains:** `cloud-inventory.hosts → split → tls-check → collect → cti-ioc-match → notify(pagerduty)`; `+ subdomain-takeover → finding-correlate`.
- **Risks/sandbox:** `tlp_max` (no TLP:RED), cap of 200k IOCs. Exclusion of CDN ranges for false positives.
- **Feasibility:** ✅. Simple STIX patterns only. Prefer JA4/JARM over JA3.

#### `ransomware-watch` · scan · V4 C3 E2 · **P 6** (with PRO key)
- **What it does:** searches for mentions of the domain, company name, and suppliers on leak sites via aggregators.
- **I/O:** `domain:any` → `findings`, `victims`, `summary`.
- **Finding:** `ransomware-victim` (`<source>/<group>/<post>`). A fuzzy match comes out as info, an exact match on the domain as critical.
- **Source:** ❗ ransomware.live **PRO API** (free key, corporate use allowed). v2 is "personal use only". RansomLook (CC BY data) as a fallback.
- **Chains:** `import-inventory(supplier domains) → ransomware-watch → finding-events(new) → notify(email procurement)`.
- **Risks/sandbox:** metadata only, no Tor and no downloads.
- **Feasibility:** ⚠️.

#### `llm-root-cause` · llm · V4 C3 E3 · **P 4**
- **What it does:** deterministic clusters by anchor (package, CVE, configuration, owner). The LLM writes only the title and the explanation.
- **I/O:** `findings`, `findings_b`, `findings_c` → `clusters:issues`, `report`, `findings`.
- **Finding:** `root-cause` (`<anchor-type>/<value>`).
- **Chains:** `container-scan + osv-lookup → llm-root-cause → jira-ticket` (one ticket per cluster) `→ ticket-sync`.
- **Risks/sandbox:** the identity stays in code. Nonce delimiters. Cache per key plus a hash of the members.
- **Feasibility:** ✅.

#### `evidence-pack@builtin` · builtin · V5 C3 E3 · **P 5**
- **What it does:** an audit ZIP with a summary PDF, a controls CSV, history, accepted risks, SLA adherence, runs, and coverage. SHA-256 manifest signed with ed25519. It adds the DORA mapping (art. 8-10, 24-25).
- **I/O:** optional `compliance:report` → `attachment`, `report`, `result`.
- **Chains:** `cron quarterly: evidence-pack@builtin(nis2, 90d) → notify(email CISO)`.
- **Risks/sandbox:** evidence capped at 2KiB, recipients chosen by an admin. It is audit support, not a certification.
- **Feasibility:** ⚠️. A dedicated signing key, or a per-domain one separate from the plugin signatures. No copied ISO text. PCI DSS 4.0.1.

#### `nl-workflow-builder@builtin` · console function · V4 C5 E3 · **P 6.7**
- **What it does:** translates a request into a draft graph and cron, validates it with the DAG and type validator, and does 1 to 2 repair rounds. It does not save and does not run.
- **Source:** the Settings LLM endpoint, structured output with an enum of installed ids, fallback to JSON mode.
- **Risks:** explicit targets only, saving with the editor role, secrets only as `*_env` names.
- **Feasibility:** ✅. It lowers the barrier to entry for the recipes in §5.

### 4.3 "Strategic" tier (high value, high effort)

#### `k8s-audit` · scan · V5 C5 E4 · **P 6.25**
- **What it does:** a read-only audit of RBAC, pods and workloads, NetworkPolicy, PSA, and exposed Services. It exports images, endpoints, nodes, and `relations`.
- **I/O:** `cluster:any` → `result`, `images` (Items), `endpoints`, `nodes`, `relations`, `findings`.
- **Finding:** `k8s-misconfig` (`<check>/<ns>/<kind>/<name>[/<container>]`, asset `k8s://<cluster>`).
- **Source:** Kubernetes API, k8s.io/api with a thin client (Apache-2.0). A custom ClusterRole (view plus RBAC) in the documentation.
- **Chains:** `k8s-audit.images → container-scan → kev-check → vuln-priority-intel → risk-score → notify`; `k8s-audit.endpoints → split → port-scan → tls-check`; `k8s-audit.nodes → db-exposure`; `→ compliance-map(CIS K8s)`.
- **Risks/sandbox:** **never** get or list on secrets. No exec plugin in the kubeconfig, so on EKS and GKE a static token is needed. Pagination. A 403 means no finding for that check.
- **Feasibility:** ✅.

#### `exposure-graph@builtin` (absorbs `cloud-attack-path`) · builtin · V5 C5 E4 · **P 6.25**
- **What it does:** an asset → service → vulnerability, IOC, and leak graph, cross-run and cross-workflow from the DB with `asset_meta` and triage, plus the run's `relations`. It computes paths from the internet to the crown jewels.
- **I/O:** source, or optional `findings` → `findings`, `graph`, `paths:issues`, `result`.
- **Finding:** `attack-path` (`<entry-fp>/<target-fp>`, `evidence.members`, `evidence.hops`).
- **Chains:** `cron: exposure-graph@builtin → finding-filter → jira-ticket` (one ticket per path); `→ llm-triage → notify(email)`.
- **Risks/sandbox:** combinatorial explosion (max_depth ≤4, max_paths, timeout, fixed templates from the start). RBAC on the workflows read.
- **Feasibility:** ⚠️. Requires the shared **edge schema** (§6) and materialization after each run.

#### `cspm-check` (with secrets module) · scan · V5 C4 E4 · **P 5**
- **What it does:** 15 to 20 high-signal CIS checks per provider, starting with AWS: IAM credential report, security groups and NSGs on admin ports, logging, encryption, public snapshots, storage ACLs. The `secrets.*` module covers rotation, public policies, purge protection, and KMS rotation.
- **I/O:** `account:any` → `result`, `exposed`, `relations`, `findings`.
- **Finding:** `cloud-misconfig` (`<check>/<region>/<resource>`), `secrets-posture`.
- **Source:** native API with SecurityAudit, Reader or viewer plus securityReviewer. It reuses the SigV4 and OAuth2 from cloud-inventory. Prowler and Steampipe do not integrate: their output goes through scanner-import.
- **Chains:** `cspm-check.exposed → split → port-scan → ssh-audit → finding-correlate` (misconfig confirmed by actual reachability); `→ compliance-map → servicenow-ticket → ticket-sync`.
- **Risks/sandbox:** never GetSecretValue or Decrypt. AWS-managed and asymmetric KMS keys are skipped. Backoff on throttling.
- **Feasibility:** ✅. The real risk is maintenance.

#### `approval-gate@builtin` · builtin · V5 C4 E4 · **P 5**
- **What it does:** pauses the run until someone approves or rejects, and emits on `approved`, `rejected`, and `decision`.
- **Source:** Slack Block Kit (HMAC, Socket Mode for on-prem installations). **Teams**: the O365 connectors are retired as of May 2026 and Action.Submit does not work without a bot, so cards with Action.OpenUrl toward single-use signed links are used, with an optional bot. **Opsgenie** closes on 5 April 2027, so Jira Service Management Ops or PagerDuty.
- **Chains:** `remediation-pr(dry_run) → approval-gate → remediation-pr(apply)`; `cmdb-import.meta → approval-gate → asset-meta-sync@builtin`.
- **Feasibility:** ⚠️. **It changes the engine**: persisted WAITING state is needed, beyond the per-run hour and the FLOW_NODE_TIMEOUT. An approval page in the console as a fallback. RBAC on who approves.

#### `remediation-pr` · alert · V4 C3 E4 · **P 3**
- **What it does:** draft PRs with the manifest bump (go.mod, package.json, requirements, pom) and IaC patches from reviewed templates. It never merges.
- **Source:** GitHub Git Data API or GitLab commits API, with fine-grained tokens on a repo allowlist.
- **Risks/sandbox:** lockfiles are not regenerated without the package manager: the CI does it, and the PR states so. Patch and minor only. Maximum `max_prs`, dedup by a branch derived from the fingerprint.
- **Feasibility:** ⚠️. It only makes sense with approval-gate.

#### `winrm-inventory` · inventory · V4 C4 E4 · **P 4**
- **What it does:** fixed CIM over HTTPS 5986: build and UBR, hotfixes, software, Defender, firewall, BitLocker, LSA, WDigest. CVEs from the MSRC CVRF FixedBuild.
- **Finding:** `package-vuln` (`windows/<release>/<CVE>`, compatible with CVEDi and therefore with kev, epss, and exploit-intel without changes), `host-config`, `os-eol`.
- **Source:** masterzen/winrm (Apache-2.0), MSRC CVRF v3 (free, monthly index cached), gokrb5.
- **Chains:** `ad-ldap-audit.computers → split → winrm-inventory → kev-check → vuln-priority-intel → risk-score → sla-breaches → notify`.
- **Feasibility:** ⚠️. The UBR→CVE mapping is complex (fallback on KB supersedence). Without local admin, Defender and BitLocker come out as "unknown".

#### `zap-baseline` · webappscan · V4 C3 E4 · **P 3**
- **What it does:** ZAP in baseline with the Automation Framework (spider, passiveScan-wait, OpenAPI import, JSON report). No active scan.
- **Finding:** `dast-alert` (`<zap-id>/<path-template>`).
- **Source:** ZAP 2.17 (Apache-2.0, Java 17+), pinned version and add-ons, `-addonupdate off`, daemon on 127.0.0.1 with a random API key. The AJAX spider is an optional layer (+300MB).
- **Risks/sandbox:** ZAP's traffic bypasses netguard, so a **netguard proxy** is needed (§6). Mandatory Docker profile (2048MiB, 600s). About +400MB to the image.
- **Feasibility:** ⚠️.

#### `repo-scan` · scan · V4 C4 E3 · **P 5.3**
- **What it does:** a shallow clone (`--filter=blob:limit`) and Betterleaks over the limited history. SAST with opengrep and a rule pack with a suitable license. Lockfiles via the lockfile-inventory parser.
- **Finding:** `code-secret`, `sast` (`<repo>/<rule>/<file>/<snippet hash>`).
- **Source:** Betterleaks (MIT), opengrep (LGPL-2.1, external binary), git.
- **Risks/sandbox:** hooks disabled, https only, token via GIT_ASKPASS. ❗ **The Semgrep Registry rules (Semgrep Rules License v1.0) cannot be distributed** in a commercial or SaaS product. opengrep-rules has been archived since November 2025. Only permissive or AGPL packs, or ones mounted by the operator. That is why it is strategic and not "Next".
- **Chains:** `repo-scan + js-secrets → finding-correlate` (same hash = secret in production, critical); `repo-scan.packages → osv-lookup → vuln-priority-intel`.

### 4.4 "To evaluate" tier (uncertain risk, cost, or source)

| Plugin | P | Why it is here | Condition to promote it |
|---|---|---|---|
| `internet-search-discovery` (Shodan, Censys) | 8 theoretical | ❗ No usable free tier for the search. Shodan for commercial use starts at Freelancer at $69/month, Censys at Starter. | A customer with their own keys (BYOK). A credit budget per run, output only toward surface-scope. |
| `leak-exposure-monitor` (IntelX, Hudson Rock, GitHub code) | 4 | ❗ GDPR and DPIA. Hudson Rock free is unofficial, LeakCheck is paid, IntelX is limited. | Start with GitHub code search (free) plus the HIBP already present. Counts and metadata only. |
| `web-screenshot` | 2.25 | Chromium runs untrusted JS, bypasses netguard without a proxy, +150-300MB, insufficient RLIMITs. | netguard proxy available (§6), optional rootfs, Docker profile. |
| `ot-identify` | 4 | PLC safety is the main constraint. Active DNP3 and IEC-104 excluded. | A "fragile" mode (TCP connect only), opt-in per target, agreed windows. CVEs via CSAF later. |
| `reputation-intel` | 4.5 | It overlaps with threat-intel and dnsbl. VirusTotal Public forbids corporate use, Talos has no API. | Implement it as an AbuseIPDB provider of `threat-intel`. VirusTotal only with a Premium key. |
| `cti-sighting-push` | 3 | Risk of exfiltration toward an arbitrary MISP (same class as S6). | A base_url allowlist tied to the secret, `dry_run` by default, mandatory TLP, a kind allowlist. |
| `fp-likelihood` | 3 | It can hide a true positive from the notifications, and plugins do not see the triage. | A cached bundle of the Debian tracker, Ubuntu OSV, and Red Hat VEX. A triage proposal only. |
| `fair-quant` | 2.7 | Risk of fake precision. EPSS is not an annual frequency. Low combinability. | A magnitude table provided by the customer. "FAIR-inspired", always with P10-P90. |

---

## 5. End-to-end recipes

Each recipe is built as a workflow in `test/recipes_test.go` and created with
`POST /api/workflows`, with the same validation as the console; the test
also checks the cycles the way the engine runs them. Three rules hold for
all of them:

- a node that iterates (`surface-scope`, `subdomain-enum`, `cmdb-import`,
  `cloud-inventory`, `registry-audit`, `k8s-audit`, and `web-crawl` with
  `iterate` by default, `split`) sends downstream **only** the items port,
  and everything downstream runs in the loop up to `collect`. To use its
  lists as well (`hosts`, `urls`, `meta`, `relations`, `findings`) you need
  `iterate=false`, and `split` where you want the loop;
- `finding-events@builtin`, `approval-gate@builtin`, and the nodes with
  persistent state (`ct-monitor`, `exec-brief`) stay outside the loops;
  `finding-events` does not need inputs: it runs at the end of the run and
  sees the whole run;
- an input port receives a single value: branches are merged with
  `findings_b`/`findings_c` (and `expected_inputs`) or with `merge` (up to six
  inputs), never with multiple edges on the same port.

**R1. Continuous EASM with alerting on new assets** (SOC, infrastructure team)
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
Discovers, filters by scope, scans, and alerts on new assets (shadow assets, certificates, EOL technologies), with scope in a single place.

**R2. Threat-informed patch management** (IT ops, vulnerability manager)
```
cmdb-import(iterate=false).meta → asset-meta-sync@builtin
cmdb-import.hosts → split → ssh-host-inventory.packages → osv-lookup → collect
  → kev-check → epss-score → exploit-intel ─────────────────────────────findings──┐
ad-ldap-audit.computers → split → winrm-inventory.software → osv-lookup → collect
  → kev-check → epss-score → exploit-intel ───────────────────────────findings_b──┴→ vuln-priority-intel(expected_inputs=2) → risk-score
sla-breaches@builtin → jira-ticket ;  finding-events.resolved → ticket-sync(jira)
```
Prioritizes patches with KEV, SSVC, and ransomware and the real criticality from the CMDB (via asset-meta-sync), with automatic opening and closing of tickets. One enrichment chain per branch: an enricher with two branches merged upstream would resolve the findings of the branch that does not arrive.

**R3. Verified cloud posture down to the ticket** (cloud security, platform)
```
cspm-check.exposed → split → port-scan ─result→ ssh-audit → collect ─findings──┐
cloud-inventory(iterate=false).assets → dangling-dns ───────────findings_b─────┼→ finding-correlate(expected_inputs=3) → servicenow-ticket
cspm-check.findings ────────────────────────────────────────────findings_c─────┘
the same three branches → compliance-map(CIS, NIS2) ;  finding-events.resolved → ticket-sync
```
Separates theoretical misconfig from reachable misconfig and brings fewer false positives into ITSM. compliance-map receives the scanner findings, not the `correlation` (which, as a derived kind, it ignores).

**R4. Supply chain from the repository to the PR** (AppSec, development)
```
repo-scan.packages / lockfile-inventory → osv-lookup → kev-check → vuln-priority-intel
  ─matched→ remediation-pr(dry_run) ─plan→ approval-gate@builtin ─approved→ remediation-pr(apply).plan
iac-scan.findings → sarif-export + github-issue ;  repo-scan + js-secrets → finding-correlate (secret in production)
```
remediation-pr wants the `package-vuln` findings: they are on `matched` of vuln-priority-intel, while `findings` carries the derived `ssvc`.

**R5. From the cluster to the exploited CVE** (platform, SRE)
```
k8s-audit(iterate=false).images → split → container-scan → kev-check → collect ─b┐
                                        → image-trust ─────────────── collect ─c┤
k8s-audit.findings ──────────────────────────────────────────────────────────a┴→ merge → exposure-graph@builtin.findings
k8s-audit.relations ─────────────────────────────────────────────────────────────────→ exposure-graph@builtin.relations
exposure-graph.findings → notify(pagerduty)
k8s-audit.images → expect.actual ;  registry-audit(iterate=false).images → expect.expected  (shadow image) ─drift→ alert
```
Answers the question "are unsigned images with KEV CVEs running in production behind a public LoadBalancer?". With `iterate` on, k8s-audit would send downstream only `image`, and `relations` would never reach exposure-graph.

**R6. Web and API in depth** (AppSec, internal pentest)
```
subdomain-enum(iterate=false) → surface-scope(iterate=false).urls → split (one loop per site):
  http-headers + web-misconfig + auth-surface(pages ← web-crawl(iterate=false).pages)
  + js-secrets ─endpoints→ api-surface ─spec→ zap-baseline  → merge (6 inputs) → collect ──┐
surface-scope.hosts → edge-shield.unprotected → split → nuclei-scan → collect ┐              │
oidc-audit (sso/auth host) ──────────────────────────────────────────────── merge ────────┼→ finding-correlate → risk-score → jira-ticket
```
risk-score receives the findings of the branches and the `correlation` from finding-correlate.

**R7. Internal Windows network and EDR coverage** (infrastructure team, SOC)
```
ad-ldap-audit.computers → split → port-scan(445,139,3389,5900) → smb-audit + remote-access-audit → merge → collect ┐
smb-audit.hosts → collect → endpoint-coverage.discovered ← ad-ldap-audit.computers                                │
lan-discovery (llmnr, nbns) ───────────────────────────────────────────────────────────────────────────────────────┼→ finding-correlate(NTLM relay, initial access)
endpoint-coverage.uncovered → split → nmap-scan → cve-lookup → kev-check → collect ─────────────────────────────────┘
  → risk-score (branches + correlation) → servicenow-ticket
```

**R8. Multi-scanner consolidation** (vulnerability management with Nessus or Qualys)
```
http(secrets *_env) → scanner-import.report ;  scanner-import.findings → finding-filter(rules ← csaf-advisory(vex).vex_rules)
finding-filter.kept → vuln-priority-intel → risk-score → jira-ticket ;  kept → defectdojo-push
finding-events.resolved → ticket-sync
```
Requires scanner-import's pull mode, or the `http` node with secrets (§6).

**R9. Brand and DNS hygiene** (security awareness, legal)
```
lookalike-domains ─findings─┐
ct-monitor ─────findings_b──┼→ finding-correlate → finding-events@builtin ─new→ notify(teams) + jira-ticket(project=LEGAL)
subdomain-enum(iterate=false).subdomains → dangling-dns + subdomain-takeover → merge ─findings_c┘
```

**R10. Monthly governance and audit** (CISO, compliance)
```
findings-report@builtin(compare_days=30).result → exec-brief.summary
sla-breaches@builtin.result → exec-brief.sla ;  finding-events.result → exec-brief.events
exec-brief.attachment → notify(email, PDF attachment)
cron quarterly: evidence-pack@builtin(nis2|dora|pci) → notify(email)
```
evidence-pack reads from history the `compliance` findings that compliance-map emits in the scanning workflows (as in R3); alternatively `compliance-map.report → evidence-pack.compliance` in the same scanner workflow. compliance-map alone has no findings to map.

**R11. CTI loop** (SOC with MISP or ISAC)
```
cloud-inventory(iterate=false).hosts → split → tls-check → collect → cti-ioc-match → notify(pagerduty)
                                                                   → cti-sighting-push(dry_run, iocs + findings)  [To evaluate]
```

---

## 6. Required platform evolutions

**Shared libraries (wave 1)**
- `plugins/cloudranges`: AWS, GCP, Azure ServiceTags (link scraping with a fallback), Cloudflare, Fastly, Oracle. Cache with TTL and embedded snapshot. Used by surface-scope, dangling-dns, netblock-recon, and edge-shield.
- `plugins/eol`: endoflife.date v1 client with cache, slug redirect handling, and embedded table. Used by web-fingerprint, smb-audit, ad-ldap-audit, ssh and winrm-inventory, and image-trust.
- `plugins/secretmask`: masking, hash for the keys, and ruleset version. Used by js-secrets, repo-scan, iac-scan, scanner-import (Burp), and leak-exposure-monitor.

**Finding contract and model**
- **Extension of `enrich.CVEDi`** to `evidence.cves` for `scanner-vuln`, `vendor-advisory`, and `ssvc`, so that kev, epss, and exploit-intel apply on their own.
- **`relations` schema** (src fingerprint, dst fingerprint, type) as a conventional port, for k8s-audit, cspm-check, and exposure-graph.
- Registration of the new kinds with the key shape in the `03-findings.md` catalog (about 35 new kinds).
- **Read-only `asset_meta` context** for plugins, as an optional input injected by the host: closes the gap where risk-score takes criticality from the config.

**Engine**
- **Per-plugin persistent state** (KV per node and workflow, written by the host): ct-monitor's cursor, the cloudranges and CVRF cache, the `stale-ci` state after N absences. Today /tmp is shared and untrusted.
- **Run WAITING state** with signed callbacks: it is the prerequisite for approval-gate.
- **Built-in sink `asset-meta-sync@builtin`**.
- An **`http` node with `*_env` secrets** tied to AllowedHost: needed for R8, scanner-import, posture, and Dependency-Track.
- **filter and list-ops with numeric comparisons**, merge with more than 2 inputs: needed by many recipes (severity ≥, epss ≥).
- **Per-plugin capabilities** (e.g. `CAP_NET_BIND_SERVICE` only for lan-discovery) instead of a global PLUGIN_UID=0.

**Sandbox and image**
- **Local netguard proxy** for the external binaries that do their own networking: trivy repo, ZAP, Chromium. Today only the destination is verified.
- New Dockerfile stages with sha256 pinned: Betterleaks, opengrep (optional), ZAP plus JRE (optional rootfs), headless Chromium (optional). Verification of trivy's cosign signature.

**UI and documentation**
- Real `graph` rendering, not as json, for exposure-graph and api-surface.
- Approval page, mandatory attributions (VulnCheck KEV, RansomLook CC BY, dnstwist and Betterleaks NOTICE).
- Fix the outdated documents: `risk-score.md` (internet-exposure is emitted by shodan-host), the README asset section (routing by owner is now done with finding-events and list-ops), the duplicated paragraph in `PLUGINS.md`, the "in progress" in `03-findings.md`.

---

## 7. Roadmap in three waves

**Wave 1, 0-3 months: surface, web, and closing the loop**
- Prerequisites: `cloudranges`, `eol`, `secretmask`, documentation fixes.
- Plugins: surface-scope, web-crawl, web-fingerprint, js-secrets, auth-surface, oidc-audit, cloudnative-exposure, dangling-dns (after cloudranges), vuln-priority-intel, ticket-sync, smb-audit, remote-access-audit, iac-scan, lockfile-inventory, exec-brief.
- Enabled recipes: R1 (without ct-monitor and netblock), partial R6, partial R9, R10 (exec-brief).

**Wave 2, 3-6 months: authoritative inventory, internal network, intelligence**
- Prerequisites: persistent plugin state, `asset-meta-sync@builtin`, the `http` node with secrets, the CVEDi extension, numeric comparisons in filter and list-ops.
- Plugins: cmdb-import, scanner-import, api-surface, ssh-host-inventory, ad-ldap-audit, endpoint-coverage (Defender and Intune first), tls-deep, edge-shield, netblock-recon, ct-monitor (after the state), lookalike-domains, lan-discovery (active), csaf-advisory (after CVEDi), cti-ioc-match, registry-audit, image-trust, sbom-generate, printer-bmc-audit, ransomware-watch, llm-root-cause, evidence-pack@builtin, nl-workflow-builder.
- Dependencies: cmdb-import → asset-meta-sync. smb-audit, ad-ldap-audit → endpoint-coverage. lockfile-inventory → repo-scan.

**Wave 3, 6-12 months: exposure platform and automation**
- Prerequisites: `relations` schema, WAITING state, netguard proxy, per-plugin capabilities.
- Plugins: k8s-audit (which emits `relations`), cspm-check, exposure-graph@builtin (after k8s-audit and cspm), approval-gate@builtin, remediation-pr (after approval-gate), winrm-inventory, zap-baseline (after the proxy), repo-scan (after the rule pack choice).
- Decisions on the "To evaluate" tier: web-screenshot (after the proxy), internet-search-discovery and leak-exposure-monitor (BYOK and DPIA), ot-identify (pilot customer).
- Enabled recipes: R3, R4, R5 complete, R7 with full EDR coverage.

---

## 8. Verified sources

- crt.sh, rate limit: https://groups.google.com/g/crtsh/c/QXQFoy331pE · SSLMate CT Search API: https://sslmate.com/help/reference/ct_search_api_v1, https://sslmate.com/pricing/ct_search_api · certspotter: https://github.com/SSLMate/certspotter
- dnstwist: https://github.com/elceef/dnstwist · RDAP bootstrap: https://data.iana.org/rdap/dns.json
- RIPEstat: https://stat.ripe.net/docs/data_api · Cloud ranges: https://ip-ranges.amazonaws.com/ip-ranges.json, https://www.gstatic.com/ipranges/cloud.json, https://www.cloudflare.com/ips-v4, https://docs.oracle.com/iaas/tools/public_ip_ranges.json, https://www.microsoft.com/download/details.aspx?id=56519, https://api.fastly.com/public-ip-list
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
