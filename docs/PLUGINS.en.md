# Plugins

Every checkmate capability is a plugin: a program that declares a
**manifest** (name, typed ports, config schema, result shape) and
implements **Execute** (config and input data → data on the output
ports). Plugins compose into workflows. The normative reference is
`plugincontract/contract.go`.

How to write, test, package, and install a plugin:
**[docs/plugin-dev/](plugin-dev/README.md)**.

```sh
go run ./cmd/plugin-new -name my-check -category scan -findings   # skeleton with tests
```

## In brief

| Topic | Where |
|---|---|
| Your first plugin in ten minutes | [01-quickstart.md](plugin-dev/01-quickstart.md) |
| Manifest, ports, `Input`/`Output`, UI, iterations (`Items`, `Collects`) | [02-contract.md](plugin-dev/02-contract.md) |
| Findings: identity, severity, lifecycle, kinds in use | [03-findings.md](plugin-dev/03-findings.md) |
| subprocess and `.so` runtimes, stdio protocol, limits, restarts, timeouts | [04-runtimes.md](plugin-dev/04-runtimes.md) |
| Sandbox: rootfs, user, namespaces, seccomp, rlimit, cgroup, environment, netguard | [05-sandbox.md](plugin-dev/05-sandbox.md) |
| Testing | [06-testing.md](plugin-dev/06-testing.md) |
| Build, signing, trust, upload, `install-repo`, versions | [07-packaging.md](plugin-dev/07-packaging.md) |
| Best practices | [08-best-practices.md](plugin-dev/08-best-practices.md) |
| Plugins in Python or other languages | [09-non-go.md](plugin-dev/09-non-go.md) |

The points that matter most:

- **Two runtimes.** The subprocess (default) is a separate executable that
  speaks JSON over stdio: stdout belongs to the protocol, logs go to stderr.
  The `.so` runs in the host process without isolation and requires
  `trust=trusted` and a valid signature.
- **Sandbox.** An untrusted plugin installed via the API runs in a rootfs:
  chrooted, as `nobody`, with no capabilities, under seccomp and rlimit, and
  with a filtered environment (`PLUGIN_ENV_ALLOW` for secrets). For a static
  binary, `make rootfs NAME=base` is enough.
- **System dependencies.** A plugin that declares `Requires` (e.g. `nmap`)
  runs only in a rootfs that contains them: `make rootfs NAME=nmap-scan CMDS=nmap`.
  Nothing is installed on the host.
- **Effects.** The manifest declares in `Effects` what the plugin does
  outside its own process (`net:public`, `net:private`, `intrusive`,
  `reads:all-data`, `writes:external`, `secrets`, `none`): with no
  declaration it defaults to `net:public` + `net:private` + `intrusive`.
  Plugins with `reads:all-data` are the ones that people acting on behalf of
  teams do not run. Semantics in
  [02-contract.md](plugin-dev/02-contract.md#effetti).
- **Installation.** Upload the binary (`POST /api/plugins/install`), build
  from an `https://` repository (`POST /api/plugins/install-repo`, always
  `untrusted`), or, in development, a file in `PLUGIN_DIR`. With `ADMIN_TOKEN`
  set, installing and uninstalling require that token.
- **Network.** Calls to user-chosen destinations go through
  `plugins/netguard`, which blocks cloud metadata and link-local.

## Bundled plugins

The individual plugin cards are in [docs/plugins/](plugins/).

| Plugin | Category | What it does |
|---|---|---|
| `port-scan` | scan | TCP connect over ranges and sets (`top20`, `top100`, `web`, `db`), in parallel, with retries, through netguard. Limits: `concurrency` ≤ 1024, `retries` ≤ 5, `timeout_ms` ≤ 30000. Emits `open-port` findings |
| `nmap-scan` | scan | nmap `-sT` with service and version detection, CPE and OS. Requires nmap in the rootfs. Target of at most 65536 addresses (IPv4 /16, IPv6 /112), output ≤ 64 MiB. OS detection needs root (`PLUGIN_UID=0`). Emits `open-port` findings with product, version, and CPE |
| `tls-check` | scan | Certificate (expiry, chain, name, RSA keys < 2048, SHA-1 signatures), negotiated version and cipher, TLS 1.0/1.1 accepted. Findings `tls-certificate`/`tls-protocol`. [Card](plugins/tls-check.md) |
| `tls-deep` | scan | Full TLS examination over all A/AAAA records (≤ 16): cipher suites accepted per version from SSLv3 to TLS 1.3 with hand-written ClientHellos (including EXPORT, NULL, anon, RC4, DES) and server ordering, JARM (a rewrite of jarm.py, BSD-3), CRL-first revocation with OCSP only as a fallback, optional abuse.ch SSLBL. STARTTLS for SMTP, IMAP, POP3, FTP, LDAP, and PostgreSQL. `max_handshakes` ≤ 400 per address; a partial enumeration = no findings. Findings `tls-cipher`, `tls-protocol`, `tls-revocation`, `threat-intel`. [Card](plugins/tls-deep.md) |
| `http-headers` | webappscan | HSTS, CSP, X-Frame-Options/frame-ancestors, nosniff, Referrer-Policy, Permissions-Policy, cookie flags, versions in Server/X-Powered-By, redirect to https. Finding `http-header`. [Card](plugins/http-headers.md) |
| `http-exposure` | webappscan | Sensitive resources exposed under a URL (`.git`, `.env`, backups and SQL dumps, server-status, phpinfo, actuator, pprof, OpenAPI, metrics, security.txt, robots.txt). GET/HEAD only, content signature and baseline against soft-404s, ≤ 64 KiB per response, `concurrency` ≤ 10. Finding `http-exposure`. [Card](plugins/http-exposure.md) |
| `content-discovery` | webappscan | dirbuster-style dictionary search for unlinked directories and files (panels, backups, configs, repositories, logs, APIs, uploads): about 330 curated entries with a category, plus extra `words` and `extensions`, recursion ≤ 3 levels. Calibration against soft-404s per directory and extension, `rate_limit` ≤ 100/s, stops on 429 and WAF challenges; `known` input (web-crawl) to report only what the site does not link. Finding `content-discovery`. [Card](plugins/content-discovery.md) |
| `nuclei-scan` | webappscan | nuclei templates against a URL or a host: CVEs, exposures, misconfigurations. Requires nuclei and the templates (`/usr/share/nuclei-templates`) in the rootfs. Typed options (severity, tags, id, template directory), `rate_limit` ≤ 500, `concurrency` ≤ 50, `timeout_ms` ≤ 540000, JSONL ≤ 32 MiB. Always excluded: OAST, the code/headless/javascript/file protocols, fuzzing, DoS, login, and brute force. Findings `web-vuln` and `cve` (for `kev-check` and `epss-score`). [Card](plugins/nuclei-scan.md) |
| `web-misconfig` | webappscan | A site's configuration: CORS that reflects the Origin or accepts `null`, wildcard with credentials, dangerous methods in `Allow` and TRACE enabled (never PUT or DELETE), directory listing on the URL and on 8 common directories, security.txt missing or expired, error pages with stack traces or versions. Around fifteen GET/OPTIONS/TRACE requests, ≤ 64 KiB per response, redirects only with `follow_redirects` (≤ 3, same origin). Finding `web-misconfig`. [Card](plugins/web-misconfig.md) |
| `web-crawl` | webappscan | A JavaScript-free crawler confined to the same host: robots.txt (honored and used as a source of paths, 5xx = disallow), sitemap and sitemap index including gzip, links, forms (never submitted), and scripts; optional Wayback CDX (off by default, ≤ 20 requests/min). GET only, no logout/delete/unsubscribe URLs, paths with id/UUID/hash grouped into templates (`per_template` ≤ 200), `max_pages` ≤ 1000, stop on 429/503. One page per iteration on the `page` port (Items); outputs `pages`, `scripts`, `forms`, `endpoints`, `count`. No findings. [Card](plugins/web-crawl.md) |
| `web-fingerprint` | webappscan | A site's technologies (server, languages, frameworks, CMS, JS libraries, CDN and WAF) from headers, cookie names, meta tags, HTML, URLs and script headers, favicon mmh3, with confidence; own signature table (no GPL data from Wappalyzer). `services` output with CPE 2.3 in banner-grab form for `cve-lookup` → kev/epss; end of support via `plugins/eol` (endoflife.date v1, cache and embedded table, `eol_offline`). Findings `web-technology` and `eol-software` (never without a version; high beyond one year). [Card](plugins/web-fingerprint.md) |
| `web-screenshot` | webappscan | Page images with headless Chromium (chrome-headless-shell in the optional rootfs, Docker image with `WEB_SCREENSHOT=1`, `PLUGIN_MEMORY_MB` ≥ 1536): all browser traffic through the netguard proxy (it does not start without the proxy), DevTools over a pipe, no DNS resolution of its own, one browser context per URL, non-http(s) requests and those beyond `max_requests` blocked, site authentication always refused. Gallery in the console (`gallery` UI), rows with status, title, final URL, and sha256; `max_urls` ≤ 50. A view: no findings. [Card](plugins/web-screenshot.md) |
| `js-secrets` | webappscan | Secrets in public JavaScript: the page and inline scripts, same-site scripts and allowlisted CDN scripts, declared source maps (including inline) or guessed ones; about thirty rules on token formats with gitleaks/Betterleaks IDs, entropy used only as a filter, Supabase `service_role` JWT critical. Values always masked (`plugins/secretmask`), key `<rule>/<fingerprint>`, no credential verification. Limits on scripts (≤ 200), bytes (≤ 64 MiB), and maps. Outputs `endpoints` and `hosts` (same-domain or internal). Findings `js-secret` and `source-map`. [Card](plugins/js-secrets.md) |
| `auth-surface` | webappscan | Login pages and admin panels: 220 paths from an embedded catalog (about 120 products fingerprinted on title, body, or headers, from SecLists and nuclei-templates, MIT) plus `paths` and upstream pages. Login hygiene without authenticating (http, credentials in GET, anti-CSRF tokens, SSO hints, MFA, captcha, and rate limit) and JWTs from cookies, pages, and `token_env` decoded without verification (alg none, HS*, exp, validity, sensitive claims; never the value). GET only, redirects ≤ 3 on the same origin, ≤ 64 KiB per response, `concurrency` ≤ 10. Findings `auth-surface` and `jwt`. [Card](plugins/auth-surface.md) |
| `oidc-audit` | webappscan | Identity providers from public documents: OIDC Discovery or RFC 8414 metadata, optional JWKS and SAML metadata. alg none or HS* for the id_token, implicit and password grant, PKCE missing or plain-only, http endpoints, mismatched issuer (with tenant placeholders), RFC 9207, RSA keys < 2048 bit, published private or symmetric keys (never the value), repeated kids, weak or expired SAML certificates. GET only, ≤ 1 MiB per document, jwks_uri via netguard; does not register a client. Finding `oauth-config`. [Card](plugins/oidc-audit.md) |
| `api-surface` | webappscan | OpenAPI 3 and Swagger 2 specs (known paths or `spec_url` on the same host, JSON or YAML, ≤ 8 MiB, `$ref` never resolved), GraphQL endpoints with reduced introspection and IDE, Swagger UI and ReDoc. Operations with no security, http, staging, or internal servers (never contacted). Opt-in GET/HEAD probes on parameterless operations only, ≤ 100. Operations, relations for the graph, and `api-exposure` findings. [Card](plugins/api-surface.md) |
| `zap-baseline` | webappscan | Passive DAST with OWASP ZAP 2.17 (Automation Framework, `-cmd -silent -notel`): traditional spider (≤ 5 minutes, depth ≤ 10, no form submission), wait for the passive scan (≤ 5 minutes), optional import of an OpenAPI spec (`spec_url` or the `spec` port from api-surface) reduced to GET and HEAD operations only. No active scan, AJAX spider, OAST, or fuzzer (add-ons removed from the image). Requires java and ZAP in the rootfs (image with `ZAP=1`, PLUGIN_MEMORY_MB ≥ 2048) and the netguard proxy, which is mandatory: proxy credential and random API key in a 0600 file, never in argv. Finding `dast-alert` per rule and path template. [Card](plugins/zap-baseline.md) |
| `dns-mail` | scan | MX, SPF, DMARC, CAA, MTA-STS of a domain. Finding `dns-mail`. [Card](plugins/dns-mail.md) |
| `dns-audit` | scan | A domain's authoritative nameservers: AXFR granted (count and 5 sample names only), DNSSEC (DS, DNSKEY, expired or expiring RRSIG signatures), open recursive resolver, wildcard, lame delegation, single NS or NS in the same /24. Queries via netguard, `axfr_max_records` ≤ 1000000, `timeout_ms` ≤ 120000. Finding `dns-audit`. [Card](plugins/dns-audit.md) |
| `rdap-domain` | scan | A domain's registration via RDAP (IANA bootstrap cached for 24 hours): registrar, creation and expiry, EPP statuses, nameservers, DNSSEC. Responses ≤ 1 MiB, `timeout_ms` ≤ 120000. Finding `domain`. [Card](plugins/rdap-domain.md) |
| `ssh-audit` | scan | SSH banner and KEXINIT without authenticating: kex, host key, offered ciphers and MACs. Findings for weak algorithms, SSH-1, and Terrapin. [Card](plugins/ssh-audit.md) |
| `smb-audit` | scan | SMB without credentials: NEGOTIATE SMB1 and SMB2/3 and anonymous NTLMSSP CHALLENGE (never an AUTHENTICATE with credentials), on 445 or 139 (chosen from port-scan). SMBv1, signing not required, no encryption; NetBIOS name, domain, FQDN, and build, with end-of-support Windows releases from endoflife.date (embedded table if it does not respond). Null session only on IPC$ and only with `null_session`. At most three connections in sequence, with `delay_ms` between them. Findings `smb` and `os-eol`, `hosts` output. [Card](plugins/smb-audit.md) |
| `remote-access-audit` | scan | RDP, VNC, Telnet, and X11 with the handshake only, no login: X.224 with three protocol requests (standard security, NLA), TLS certificate and NTLM via CredSSP; RFB security types; Telnet banner and IAC options (refused); X11 connection setup without authorization. Only the open ports if port-scan feeds in. Finding `remote-access`. [Card](plugins/remote-access-audit.md) |
| `ad-ldap-audit` | scan | Active Directory via read-only LDAP: rootDSE and anonymous search without credentials; with an account and only over LDAPS/StartTLS with a verified certificate (cleartext bind refused) readable password policy and PSOs (unreadable = unknown), krbtgt age, MachineAccountQuota, stale accounts, accounts without pre-authentication, with unconstrained delegation, SPN or password-not-required, privileged group members recognized by SID, computers and LAPS expiry only (LAPS and gMSA passwords forbidden in code). No Kerberoasting or AS-REP. Pagination with `max_entries` ≤ 500000, `aggregate_accounts` for GDPR. Findings `identity` and `os-eol`, outputs `computers` and `identities`. [Card](plugins/ad-ldap-audit.md) |
| `lan-discovery` | scan | Devices on the scanner's L2 segment via NBNS NBSTAT, mDNS/DNS-SD, SSDP (with the UPnP descriptor, downloaded only from the IP that responded, ≤ 256 KiB), and WS-Discovery, all unicast over IPv4, at most 1024 addresses (networks up to /22), `rate` ≤ 1000 datagrams/s. With `passive` it listens for `passive_seconds` (≤ 900) to the LLMNR, NBT-NS, and mDNS queries of in-scope hosts, never replying; port 137 requires `CAP_NET_BIND_SERVICE` granted to the plugin (`Capabilities` in the manifest). Logged-in user names (NetBIOS suffix 0x03) never read. Outputs `devices` (estimated type), `hosts`, `services`. Finding `lan-service`. [Card](plugins/lan-discovery.md) |
| `printer-bmc-audit` | scan | BMCs and printers without login: IPMI Get Channel Authentication Capabilities and Get Channel Cipher Suites out of session (IPMI 1.5, anonymous login, cipher 0 advertised, RAKP exposure inferred: never RAKP or login with cipher 0), Redfish service root and Systems collection without credentials, IPP Get-Printer-Attributes, raw port 9100 (PJL INFO ID only with `pjl_info_id`). One check at a time with `delay_ms`. Outputs `devices` and `services` for cve-lookup. Findings `bmc` and `printer`. [Card](plugins/printer-bmc-audit.md) |
| `ot-identify` | scan | OT/ICS services exposed on a host (Modbus, S7, EtherNet/IP, DNP3, IEC-104, OPC UA, Fox, CODESYS, PCWorx, FINS, SRTP, HART-IP, ProConOS, Crimson, MELSEC). Fragile by default: just a TCP connection closed without writing, one at a time with `delay_ms` ≥ 200. Identification (Modbus FC 43/14, S7 SZL 0x0011/0x001C, EtherNet/IP ListIdentity) only for the targets in `identify_targets` (networks ≤ /24) and within the agreed, mandatory `window`; never DNP3 or IEC-104 probes. Outputs `devices` and `services`. Finding `ot-service`, high on a public IP. [Card](plugins/ot-identify.md) |
| `db-exposure` | scan | Unauthenticated access to Redis, Memcached, Elasticsearch/OpenSearch, MongoDB, CouchDB, etcd, the Docker API, and kubelet, with read-only commands and protocols implemented in the plugin. `timeout_ms` ≤ 60000 per probe, 2 minutes total. Finding `db-exposure`. [Card](plugins/db-exposure.md) |
| `cloudnative-exposure` | scan | Exposed cloud-native panels and APIs, with GET only and an embedded signature catalog: anonymous Kubernetes API server, Dashboard (skippable login), Headlamp, registry with open `_catalog`, uninitialized Vault, Consul without ACLs or with script checks, Prometheus, Alertmanager, anonymous Grafana, anonymous Argo CD, Rancher, MinIO, Jaeger, anonymous Kiali, Traefik, Envoy admin, Ray. Never credentials, at most 50 names reported, `timeout_ms` ≤ 30000 per request. Finding `cloudnative-exposure`. [Card](plugins/cloudnative-exposure.md) |
| `k8s-audit` | scan | Read-only audit of a Kubernetes cluster with a static token or an exec-free kubeconfig: workload securityContext (privileged, host namespace, hostPath, capabilities, root, seccomp, limits, mutable tags, cleartext secrets in variables), namespace PSA and NetworkPolicy, RBAC (cluster-admin, anonymous, wildcards, secrets read, escalation verbs), unrestricted LoadBalancer, Ingress without TLS. Paginated GET only, **never** secrets or configmaps, ≤ 50000 objects per resource. Images as Items on the `image` port, `endpoints`, `nodes`, and `relations` for the graph. A 403 on a required resource removes the findings output. Finding `k8s-misconfig`. [Card](plugins/k8s-audit.md) |
| `cspm-check` | scan | CIS posture of an AWS account (17 checks: IAM credential report, security groups on admin ports, EBS, public snapshots, flow logs, IMDSv1, RDS, CloudTrail, S3 public block) or Azure (6: NSG, storage, SQL) with read-only credentials, plus the `secrets.*` module (secret rotation and usage, public policies, KMS rotation, Key Vault purge protection and network): never GetSecretValue or Decrypt. SigV4 signing and OAuth2 in the plugin, fixed hosts, backoff on throttling. Outputs `exposed` (IPs and ports to confirm with port-scan) and `relations`. Findings `cloud-misconfig` and `secrets-posture`. [Card](plugins/cspm-check.md) |
| `smtp-check` | scan | Banner and EHLO extensions, STARTTLS with TLS version and certificate expiry, cleartext AUTH, VRFY, optional open relay test (never DATA). Finding `smtp`. [Card](plugins/smtp-check.md) |
| `ftp-check` | scan | Banner, anonymous login (PWD and LIST of at most 50 entries only, never downloads or writes), AUTH TLS. Finding `ftp`. [Card](plugins/ftp-check.md) |
| `snmp-check` | scan | GET of sysDescr.0 and sysName.0 over UDP with at most 10 v1/v2c communities, internal BER codec, never SET. Finding `snmp`. [Card](plugins/snmp-check.md) |
| `banner-grab` | scan | Banners of TCP ports (from config, port-scan, or nmap-scan) with service, product, and version; HEAD / on HTTP ports only. The `services` output feeds `cve-lookup` without nmap. Finding `service-banner`. [Card](plugins/banner-grab.md) |
| `ntp-check` | scan | Offset and stratum (mode 3), READVAR (mode 6), monlist (mode 7, a single request). Finding `ntp`. [Card](plugins/ntp-check.md) |
| `cve-lookup` | scan | CVEs from NVD for the CPEs found by `nmap-scan`. Optional API key (`api_key_env`, to be authorized in `PLUGIN_ENV_ALLOW`). Finding `cve`. [Card](plugins/cve-lookup.md) |
| `osv-lookup` | scan | OSV vulnerabilities of the packages from `package-inventory` or `sbom-import`. Finding `package-vuln`. [Card](plugins/osv-lookup.md) |
| `csaf-advisory` | scan | Vendor CSAF 2.0 advisories (provider-metadata from Siemens, Cisco, Red Hat, SUSE, Schneider, or the providers chosen by the BSI aggregator): `changes.csv` and public ROLIE feeds within the `since_days` window, OpenPGP signature verified with the keys from the declared fingerprint, sha512/sha256 hashes. Matching against packages (purl), services (CPE), and hand-written OT products, vers ranges and vendor forms; high/medium/low confidence (low emits info). Findings `vendor-advisory` with `evidence.cves` for kev, epss, and vuln-priority-intel; with `vex: true`, `suppress` rules with an expiry for finding-filter's `rules` port. A provider or an advisory not read or rejected: no `findings`. [Card](plugins/csaf-advisory.md) |
| `container-scan` | scan | Vulnerabilities of a container image with trivy (Requires `trivy`): system packages and libraries, `--scanners vuln` only, image validated after `--`, database in the rootfs with `skip_db_update`/`offline_scan`, registry credentials from environment variables. JSON ≤ 64 MiB, `max_vulns` ≤ 10000, `timeout_ms` ≤ 540000. Findings `package-vuln`, enrichable by kev-check and epss-score. [Card](plugins/container-scan.md) |
| `registry-audit` | inventory | Inventory of OCI registries: generic v2 (Docker Hub, Quay, GitLab, ...) with token flow and realm on the same domain only, Harbor, GHCR, ECR (SigV4), Artifact Registry (service account), ACR (v2, optional `/acr/v1` and ARM properties). Listings and manifest HEAD only, never layers; the last `max_tags` (≤ 50) tags per repository, `max_repositories` ≤ 2000, responses ≤ 8 MiB. Public repositories (anonymous access verified, visibility, policy, IAM), mutable tags, scan-on-push disabled, anonymous catalog, ACR admin user. Images as Items on the `image` port. Credentials from environment variables only. Finding `registry-misconfig`. [Card](plugins/registry-audit.md) |
| `image-trust` | scan | Trust of a container image from registry metadata only (OCI client via netguard, never the layers): cosign/Notation signatures (`.sig` tags and referrers), verification with cosign (Requires `cosign`, netguard proxy) against a keyless identity or a public key, SLSA provenance (cosign, sigstore bundle, BuildKit), pinning by digest, EOL of the declared base (`org.opencontainers.image.base.name`) with `plugins/eol`. An incomplete check emits no findings. Finding `image-trust`. [Card](plugins/image-trust.md) |
| `iac-scan` | scan | Infrastructure as code with trivy (Requires `trivy`, the same as for the image): `trivy repo` on an https repository or `trivy fs` on a base64 tar/tar.gz/zip archive extracted into a 0700 directory (≤ 32 MiB, ≤ 256 MiB extracted, no links). Terraform, CloudFormation, Kubernetes, Helm, Dockerfile, ARM with the embedded checks (`--skip-check-update`) and without remote modules (`--offline-scan`, unless `allow_module_downloads`); secrets with `secretmask` key. Token from an environment variable bound to `token_host`. Findings `iac-misconfig` and `code-secret`. [Card](plugins/iac-scan.md) |
| `repo-scan` | scan | A git repository cloned in-process with go-git via netguard (shallow, `history_depth` ≤ 1000 commits, `max_download_mb` cap, no checkout, hooks, or repository configuration): secrets in HEAD and recent history with Betterleaks (Requires `betterleaks`, never `--validation`), `secretmask` key same as js-secrets; optional SAST with opengrep (rootfs with `--build-arg OPENGREP=1`) and local rules only, the ones written for checkmate plus a pack mounted by the operator (no Semgrep Registry rules); packages from HEAD's lockfiles with `plugins/lockfilekit` on the `packages` output for osv-lookup. Repository suppressions ignored unless `honor_suppressions`. Token from `token_env` bound to `token_host`. Findings `code-secret` and `sast`. [Card](plugins/repo-scan.md) |
| `kev-check` | scan | Enrichment: input CVEs present in the CISA KEV catalog are raised to critical, with dateAdded, dueDate, ransomware use, and required action in evidence. Time-boxed in-memory catalog (≤ 32 MiB). Passes all findings downstream. [Card](plugins/kev-check.md) |
| `epss-score` | scan | Enrichment: EPSS and FIRST percentile for input CVEs, in batches of 100; from EPSS ≥ 0.5 (configurable) at least high. Passes all findings downstream. [Card](plugins/epss-score.md) |
| `exploit-intel` | scan | Enrichment: public exploits for input CVEs from Exploit-DB (`files_exploits.csv`), Metasploit modules (`modules_metadata_base.json`), and, optionally, nomi-sec PoC-in-GitHub. `exploit_public`, `exploit_sources`, `exploit_refs` in evidence; severity raised only with `severity`. Index cached in memory and on disk (≤ 64/128 MiB per catalog), https mirrors. Passes all findings downstream. [Card](plugins/exploit-intel.md) |
| `vuln-priority-intel` | transform | CISA SSVC decision (Track, Track\*, Attend, Act) per asset and CVE: Exploitation, Automatable, and Technical Impact from CISA Vulnrichment's ADP (per-CVE record cached), active exploitation and ransomware from CISA KEV and, with `vulncheck_token_env`, from the daily VulnCheck KEV backup (zip verified with sha256, attribution mandatory). Mission & Well-being from `asset_mission`, the Asset page, or the default. Without ADP, decision `none`. Derived `ssvc` findings (Act critical, Attend high, never below for members), `decisions` output; source down or beyond `max_cves` (≤ 5000): no `findings`, input on `unchecked`. [Card](plugins/vuln-priority-intel.md) |
| `dnsbl-check` | scan | IPs (IPv4 and IPv6 nibble) and domains against configurable DNSBLs (default Spamhaus ZEN and DBL, SpamCop, Barracuda); Spamhaus error codes do not count as listed. Finding `reputation`. [Card](plugins/dnsbl-check.md) |
| `asn-lookup` | scan | ASN, holder, prefix, and country of assets from RIPEstat; `exposure` findings only for countries or ASNs outside `allowed_countries`/`allowed_asns`. [Card](plugins/asn-lookup.md) |
| `threat-intel` | scan | IPs and domains against abuse.ch URLhaus and ThreatFox (Auth-Key required, `auth_key_env`), AlienVault OTX (`otx_key_env`), AbuseIPDB reputation for IPs only (`abuseipdb_key_env`, configurable minimum score and window, never `verbose`), and VirusTotal only with a declared Premium key (`virustotal_premium`). Finding `threat-intel`, high for malware or C&C hosts, abuse score ≥ 75 or ≥ 5 engines. [Card](plugins/threat-intel.md) |
| `greynoise` | scan | Public IPv4 against GreyNoise's Community API (optional key, `api_key_env`): noise, riot, benign, or malicious in evidence on the IP's findings, `threat-intel` finding (`greynoise/ip`) only for malicious ones. ≤ 100 IPs per run, one request per second. [Card](plugins/greynoise.md) |
| `shodan-host` | scan | Ports, banners, and vulnerabilities that Shodan sees for an asset (`api_key_env` required). Findings `internet-exposure` per port and `cve` that merge with those from cve-lookup. [Card](plugins/shodan-host.md) |
| `breach-check` | scan | Have I Been Pwned: breaches that the accounts of verified domains appear in (`api_key_env` required for `domain-search`), counts per breach only and never addresses or aliases; `catalog` mode without a key for the breaches a site suffered. 429 with `Retry-After` within `max_retry_wait_s`. Finding `breach-exposure`, high if passwords were leaked. [Card](plugins/breach-check.md) |
| `leak-exposure-monitor` | scan | Traces of the organization outside the perimeter, counts and metadata only: public code on GitHub that mentions internal domains or markers (code search with the customer's token, never the file contents; private repositories and `exclude_owners` discarded; `granularity: term` for counts only) and HIBP infostealer logs for the verified domains (`email-domain`, `website-domain`), reduced to counts immediately. Terms shaped like a secret are refused. Privacy notes (GDPR, DPIA) in the card. Findings `code-leak` and `stealer-exposure`; truncated search or domain not served: no `findings`. [Card](plugins/leak-exposure-monitor.md) |
| `cti-ioc-match` | scan | IOCs from MISP (restSearch to_ids with warninglist), OpenCTI (GraphQL), or a TAXII 2.1 collection, read-only with a token from an environment variable and `CTI_IOC_MATCH_ALLOWED_HOSTS`; simple STIX patterns only. Matching against IPs, names, CNAMEs, certificate SANs and fingerprints (tls-check), JARM/JA4, and IPs or domains in banners. `tlp_max` (never TLP:RED, no TLP defaults to AMBER), private IPs and CDNs excluded, `max_iocs` ≤ 200000. Derived `ioc-match` findings with `members`, `iocs` output for a sighting; platform down or list truncated: no `findings`. [Card](plugins/cti-ioc-match.md) |
| `ransomware-watch` | scan | Domains, company names, and suppliers among the victims announced on leak sites, with the ransomware.live PRO API (`api_key_env` required, the user's key) or RansomLook (CC BY 4.0, attribution in the findings). Metadata only, no Tor or downloads. Finding `ransomware-victim`: `critical` on the exact domain (`exact_severity`), `info` for the domain's name or label. A failed search: no `findings`. [Card](plugins/ransomware-watch.md) |
| `subdomain-enum` | scan | Passive subdomains from Certificate Transparency (crt.sh), optional DNS resolution; iterates one name at a time. Finding `subdomain`. [Card](plugins/subdomain-enum.md) |
| `subdomain-takeover` | scan | Orphaned CNAMEs pointing to external services (S3, GitHub Pages, Heroku, Azure, Shopify, Fastly, Netlify, Zendesk, and others, embedded catalog): CNAME chain with its own DNS queries, NXDOMAIN, a single confirmation GET. Claims nothing. Input from config, from a name, or from the `subdomains` output of `subdomain-enum`; `max_hosts` ≤ 1000, `concurrency` ≤ 50. Finding `subdomain-takeover`, high if confirmed. [Card](plugins/subdomain-takeover.md) |
| `dangling-dns` | scan | DNS records pointing to resources that others can take over: NS delegations to unregistered or expired domains (RDAP, IANA bootstrap) and orphaned delegations (parent-zone referral, SOA without authority), MX pointing to expired domains, A/AAAA pointing to cloud IPs (plugins/cloudranges) outside the `cloud_assets` inventory and silent on 80/443. Observation only, `max_hosts` ≤ 1000, `max_rdap` ≤ 200. Finding `dangling-dns`. [Card](plugins/dangling-dns.md) |
| `edge-shield` | scan | CDN and WAF (Cloudflare, Akamai, Imperva, Sucuri, Fastly, CloudFront, Azure Front Door, Bunny) from CNAME, IP ranges (plugins/cloudranges and the Imperva API, with snapshot), and headers; origin reachable directly on candidate IPs with the name's SNI and Host, comparison of normalized body, title, Location, and certificate. GET / only, no redirects followed, `max_probes` ≤ 2000. Outputs `protected` and `unprotected`, finding `edge-exposure`. [Card](plugins/edge-shield.md) |
| `ct-monitor` | scan | Certificates issued for your own domains in the CT logs: SSLMate CT Search API with an `after=` cursor in the **node's persistent state** (optional `api_key_env` key), crt.sh as a fallback at one request every 12 s. CA not allowed (`allowed_cas`), CAA per RFC 8659, unexpected wildcards, names that are new relative to the existing baseline (`new_names` port). Anomalies stay open until the certificate expires. ≤ 20 domains. Finding `ct-certificate`. [Card](plugins/ct-monitor.md) |
| `lookalike-domains` | scan | Domains similar to your own registered by others: dnstwist-style permutations reimplemented in Go (typo, IDN homoglyphs, bitsquatting, tld-swap, dictionary; NOTICE Apache-2.0), NS/A/AAAA/MX with pacing and wildcard detection, RDAP (registration, registrar), optional homepage simhash via netguard (512 KiB). `max_candidates` ≤ 5000. Finding `lookalike-domain`, high with MX, recent registration, or similar content. [Card](plugins/lookalike-domains.md) |
| `risk-score` | transform | Risk score per finding and per asset: severity × exploitability (KEV, public exploits, EPSS) × exposure (open port, Internet) × asset criticality (from config or the Asset page, `asset_meta` context). Outputs `prioritized` and `assets`, `risk` finding (one per asset). [Card](plugins/risk-score.md) |
| `finding-correlate` | transform | Groups findings into issues: same port across different kinds, same CVE on many assets, attack chains (10 rules included) plus the user's JSON rules, without evaluating code. Finding `correlation`. [Card](plugins/finding-correlate.md) |
| `compliance-map` | transform | Indicative mapping of findings to CIS Controls v8, OWASP Top 10 2021, ISO/IEC 27001:2022 Annex A, NIS2 art. 21(2), PCI DSS 4.0, and DORA art. 8-10. Report per framework, `compliance` finding. [Card](plugins/compliance-map.md) |
| `remediation-advisor` | transform | Remediation plan from an embedded knowledge base (steps in Italian, effort, references), per asset and with quick wins first. Emits no findings. [Card](plugins/remediation-advisor.md) |
| `finding-filter` | transform | Suppressions and accepted risks with a mandatory reason and an expiry; expired rules reported. Rules also from a node on the `rules` port (the `vex_rules` of csaf-advisory). The filtered list is emitted on `kept`, not on `findings`: the history stays the scanners'. [Card](plugins/finding-filter.md) |
| `llm-triage` | llm | Summary of findings in Italian via Anthropic or an OpenAI-compatible endpoint: executive summary, main risks, next steps. Input reduced deterministically and delimited as untrusted data; text only, no findings. [Card](plugins/llm-triage.md) |
| `llm-root-cause` | llm | Deterministic clustering of findings by root cause (package, CVE, configuration across several assets, owner from `asset_meta`); the model (Anthropic or OpenAI-compatible, like llm-triage) writes only the title and the explanation, between nonce delimiters, with a cache in the node state keyed by key and member hash. Finding `root-cause` with a deterministic title. [Card](plugins/llm-root-cause.md) |
| `fp-likelihood` | transform | Probability that a CVE found upstream is a backport false positive: distribution, source package, and installed version from the evidence (package-vuln), the inventory (`packages` port), the `assets` config, or the banner (`services` port, Debian/Ubuntu revision of OpenSSH); package status from the Debian security tracker JSON bundle (streaming, ≤ 512 MiB), from Ubuntu's OSV records, and from Red Hat's VEX CSAF (including Rocky and AlmaLinux), with exact dpkg/rpm comparison and EUS streams. Cache in the process and in the node state. **Proposes** the triage (`proposals`, info finding `fp-candidate` with the source fingerprint) and filters nothing: notifications and history stay the scanner's. Source down or beyond `max_cves`: no `findings`. [Card](plugins/fp-likelihood.md) |
| `poc-verify` | exploit | A proof of concept built with an LLM for each finding and run as a **non-destructive verification only** from a fixed Go allowlist (missing/weak header, value reflected with a benign marker, banner/version, reachability, X11 setup without authorization). The model only suggests the check and writes the impact and steps; the target is **always the finding's asset**, the confirmed/not-confirmed outcome is **deterministic**, everything goes through netguard (not `RawNetwork`). `solo_cve`, `max_verifiche`, `alza_gravita` only if confirmed, `per_x11`. Effects `intrusive`, `net:public`, `net:private`, `secrets`. Finding `poc-verified`, ports `poc` and `report`. [Card](plugins/poc-verify.md) |
| `fair-quant` | transform | Annualized risk in currency per asset, "FAIR-inspired": per-event loss P10-P90 from the organization's `magnitude` table (mandatory; by glob, Asset page criticality, or default; an asset with no entry stays unquantified), annual probability per class (kev, exploit_public, epss_high, severity) with broad, replaceable default assumptions; EPSS only selects the class. Lognormal Monte Carlo with a fixed seed, always P10/P50/P90 to two significant figures, assumptions in the `summary`. Outputs `quantified`, `unquantified`; `risk-quant` finding only with `emit_findings` and the customer's thresholds. [Card](plugins/fair-quant.md) |
| `hello-scan` | scan | Example of a dual-runtime plugin |
| `reach` | healthcheck | DNS, TCP, HTTP with expected statuses, latency, certificate expiry |
| `port-report` | healthcheck | Summary of a list of open ports |
| `import-inventory` | inventory | Imports the baseline of a host's expected ports |
| `cloud-inventory` | inventory | Public assets of an AWS account (EC2 IPs, Elastic IPs, internet-facing load balancers), Azure (public IPs), or GCP (external addresses, forwarding rules, VMs) with read-only credentials from environment variables; iterates one asset at a time. SigV4 signing and OAuth2 in the plugin, fixed API hosts, ≤ 1000 assets and 30 regions. Finding `cloud-exposure` for S3 buckets without public access block or with a public policy. [Card](plugins/cloud-inventory.md) |
| `surface-scope` | inventory | Merges the discovery outputs (subdomain-enum, cloud-inventory, lists, findings; up to three ports, plus the `unscoped`-typed `search` port for internet-search-discovery) into a single list of names, IPs, and URLs with their provenance, and applies the mandatory scope (domains, CIDRs, priority exclusions, providers excluded via cloudranges). One host at a time on the `host` port, error beyond `max_items` (≤ 1000). With a connected inventory it emits `shadow-asset` findings. No network. [Card](plugins/surface-scope.md) |
| `internet-search-discovery` | inventory | Passive discovery on Shodan or the Censys Platform with the customer's key (BYOK, `api_key_env` required): IPs and names that answer the queries, with a credit budget per run (`max_credits` ≤ 100; on Shodan the free balance and count plan the pages, `estimate_only` estimates without spending). The `candidates` output is `unscoped`-typed and connects only to surface-scope's `search` input; a failed search makes it absent, one stopped by the budget marks it partial (no `shadow-asset`). No contact with the hosts, no findings. [Card](plugins/internet-search-discovery.md) |
| `cmdb-import` | inventory | Assets from NetBox (`nbt_` Bearer token or legacy `Token`), ServiceNow CMDB (paginated Table API, only the mapped fields), LDAP/AD (TLS only, paginated search), or CSV, with owner, translated criticality, environment, and tags. One CI per iteration on the `host` port (≤ 1000, fails beyond), the inventory declared for `surface-scope`, and the `meta` rows for `asset-meta-sync@builtin`. With discovery connected it emits `stale-ci` after `stale_after` consecutive absences (node persistent state). Credentials from environment variables, everything via netguard. [Card](plugins/cmdb-import.md) |
| `scanner-import` | inventory | Normalizes reports from Nessus (.nessus v2), Greenbone/OpenVAS, Qualys (Host Detection List, Asset Data Report), Burp (XML), Prowler (OCSF), kube-bench, kubescape, trivy k8s, and SARIF 2.1.0 into findings `scanner-vuln` (CVE in `evidence.cves` for kev-check and epss-score), `cloud-misconfig`, `k8s-misconfig`, `node-benchmark`. Defensive XML, redaction of cookies and tokens, `cve`/`open-port` only on `native` unless `map_native`. A partial report (expected hosts missing, scan interrupted) emits no findings; ≤ 10000 findings. No network. [Card](plugins/scanner-import.md) |
| `netblock-recon` | inventory | Discovery from IP space: from an ASN (RIPEstat `announced-prefixes`, `sourceapp`), CIDR, or IP the prefixes, the RIR's RDAP block, the cloud label (plugins/cloudranges), and, on blocks up to /22, PTR and TLS SAN with a single handshake (opt-in). `org:<name>` gives only ASN suggestions. Outputs `names`, `ips`, `prefixes` to pass to surface-scope; `max_ips` ≤ 16384. Finding `netblock-asset` for IPs in use. [Card](plugins/netblock-recon.md) |
| `package-inventory` | inventory | Installed packages with version (dpkg/apk) |
| `ssh-host-inventory` | inventory | Authenticated inventory of a Linux host via SSH (golang.org/x/crypto/ssh) with an operator account and a fixed list of read-only commands, never from config: os-release, dpkg/rpm/apk packages with source name and the release's OSV ecosystem (`Debian:12`, `Rocky Linux:9`) for osv-lookup, listening sockets (`ss` or `/proc/net`), pending security updates, reboot required, `sudo -n sshd -T` only with `sudo`. Host key mandatory (known_hosts or fingerprints, no TOFU), secrets from environment variables, output ≤ 32 MiB per command. Findings `host-config` and `os-eol`, outputs `packages`, `listening`, `facts`. [Card](plugins/ssh-host-inventory.md) |
| `winrm-inventory` | inventory | Authenticated inventory of a Windows host via WinRM HTTPS (5986; HTTP refused) with NTLM (go-ntlmssp, never Basic unless chosen) or Basic inside TLS, certificate verified (system CA, `ca_cert`, or SHA-256 fingerprint). Read-only WS-Management on a fixed list: Enumerate/Pull of `Win32_OperatingSystem`, `Win32_QuickFixEngineering`, `Win32_InstalledWin32Program` (never `Win32_Product`), `MSFT_MpComputerStatus`, `MSFT_NetFirewallProfile`, `Win32_EncryptableVolume`, and `StdRegProv` GetDWORDValue/GetStringValue for UBR, RunAsPPL, LmCompatibilityLevel, and WDigest; no WinRS or PowerShell. Open CVEs by comparing the FixedBuild from MSRC's monthly CVRF (≤ 24 months, in-memory cache) with build and UBR. Findings `package-vuln` (`windows/<release>/<CVE>`, for kev-check and epss-score), `host-config` (`windows/*`), and `os-eol`; outputs `software`, `hotfixes`, `facts`. [Card](plugins/winrm-inventory.md) |
| `sbom-import` | inventory | Packages from a CycloneDX (JSON 1.2-1.6) or SPDX (JSON 2.2/2.3) SBOM, from config (≤ 2 MiB) or an upstream node, with the OSV ecosystem derived from the purl; same shape as `package-inventory`, for `osv-lookup`. `max_components` ≤ 10000; no network, no findings. [Card](plugins/sbom-import.md) |
| `sbom-generate` | inventory | SBOM of a container image with trivy (Requires `trivy`, netguard proxy): CycloneDX 1.6 or SPDX 2.3 JSON (≤ 10 MiB) on the `sbom` and `attachment` ports (for notify) and OSV packages in `sbom-import` form for `osv-lookup`. No vulnerability lookup; with `license_policy` (deny/allow SPDX, OR/AND/WITH expressions) `license-policy` finding. [Card](plugins/sbom-generate.md) |
| `lockfile-inventory` | inventory | Packages from 12 lockfile and manifest formats (package-lock, yarn 1/Berry, pnpm v5-v9, go.mod with replace, requirements pinned with ==, poetry, Pipfile, Cargo, composer, Gemfile, pom.xml with properties, NuGet) from a URL via netguard, from `mount_dir`, or from config; OSV ecosystem, purl, file, and origin (`production`, `repo`, `mount`) per package, unresolved versions in the summary. Files ≤ 32 MiB, `max_packages` ≤ 10000 (fails beyond); an unreadable file stops the node. Same shape as `package-inventory`, for `osv-lookup`; no findings. [Card](plugins/lockfile-inventory.md) |
| `baseline-diff` | diff | Open ports compared against the baseline: emits `drift` only on the differences |
| `change-watch` | diff | SHA-256 fingerprint of the TLS certificate (or public key), of a name's DNS records, or of a page's content (with dynamic parts stripped by RE2 regexes) compared against the expected fingerprints: emits `changed` only on changes. ≤ 50 objects, pages ≤ 8 MiB. Finding `change-watch`, one per object. [Card](plugins/change-watch.md) |
| `endpoint-coverage` | diff | Devices from Defender for Endpoint and Intune (an Entra ID app with read-only permissions, GET only) compared against discovered hosts (smb-audit, port-scan, csv) and against ad-ldap-audit's computers, by FQDN, short name, and IP. Missing, stale, or compromised agents, disabled antivirus, non-compliant or unsynced devices; ambiguous matches go to `uncertain`, never among the unprotected. `@odata.nextLink` on the same host only, ≤ 90 calls/min to Defender, `429` honored. Finding `endpoint-coverage` only with complete pagination across all sources; outputs `uncovered`, `covered`, `uncertain`. [Card](plugins/endpoint-coverage.md) |
| `expect` | diff | Actual results compared against a table of expected values (e.g. CSV) |
| `alert` | alert | Prepares a structured alert (title, severity, fingerprint) and lets it through only above the threshold. **Sends nothing**: connect it to `notify`. Not needed for findings (connect them directly to `notify`); it remains for drift, `expect`, and data without severity. [Card](plugins/alert.md) |
| `notify` | alert | Delivery via webhook, Slack, Microsoft Teams (Adaptive Card, text not interpreted), or email, or as PagerDuty Events API v2 events (one trigger per finding, `dedup_key` = fingerprint; a resolve with the same key for findings resolved by `finding-events`; `url` only https on `pagerduty.com`). Findings with `event: resolved` carry a title and "resolved" lines. `findings` port: summary of the findings above `min_severity` (title with counts, the first `max_items` by severity, "… and K more"; with `only_if_any` it sends nothing if there is nothing above the threshold), untrusted fields protected in Slack. `alert` port: the alert from `alert` or a text, as always. `attachment` port (email only): a PDF, HTML, CSV, or ZIP file up to 10 MiB, such as the one from `findings-report` or `evidence-pack`, with a sanitized name. Secrets from environment variables; emits no `findings`. [Card](plugins/notify.md) |
| `jira-ticket` | alert | A Jira issue per finding (Cloud v3 with ADF, Server/DC v2 with wiki markup), without duplicates: label `checkmate-<fingerprint[:16]>` or a custom field. Writes only if the severity changes; `max_issues` (20) and `dry_run`. Token from `api_token_env`. Does not close issues: `ticket-sync` does. [Card](plugins/jira-ticket.md) |
| `github-issue` | alert | A GitHub/Enterprise issue per finding, deduplicated by label or by a hidden marker in the body; optional reopening, `max_issues` and `dry_run`. Markdown body with protected fields and neutralized mentions. Token from `token_env`. [Card](plugins/github-issue.md) |
| `remediation-pr` | alert | Draft PR on GitHub/Enterprise or draft MR on GitLab for `package-vuln` findings (patch/minor bump in go.mod, package.json, requirements, pom.xml) and `iac-misconfig` findings (one-line patch from reviewed templates). `dry_run` (default) computes the plan with the exact lines and a digest without writing; `apply` opens only the plan arriving on the `plan` port, which has `RequiresApproval` and accepts only approval-gate's `approved` output. Never merges, lockfiles left to CI, `max_prs` (≤ 20), branch derived from content (no duplicates), repositories in `REMEDIATION_PR_ALLOWED_REPOS`. Token from `token_env`; no `findings` output. [Card](plugins/remediation-pr.md) |
| `siem-forward` | alert | One event per finding to a SIEM: syslog RFC 5424 (UDP/TCP/TLS, structured data), CEF, Splunk HEC, Elastic/OpenSearch `_bulk`, HMAC-SHA256-signed webhook. Batches, `max_events` (1000), backoff on 429/5xx, `ca_file`. `delivered` output. [Card](plugins/siem-forward.md) |
| `servicenow-ticket` | alert | A ServiceNow incident per finding via the Table API, deduplicated by `correlation_id` = fingerprint (searched before creating); impact/urgency from the severity, a work note when it changes, `max_tickets` (20) and `dry_run`. Instance `https://*.service-now.com` unless `allow_custom_host`; basic auth or OAuth token from an environment variable. Does not close incidents: `ticket-sync` does. [Card](plugins/servicenow-ticket.md) |
| `ticket-sync` | alert | Closes and reopens the tickets from `jira-ticket`, `servicenow-ticket`, and `github-issue` (same deduplication key) from `finding-events`' events: `resolved` closes with a verification comment (Jira by transition name or done category, ServiceNow Resolved 6, GitHub `state_reason`), `reopened` and `changed` reopen only the tickets closed by ticket-sync (label `checkmate-sync-closed` or `close_notes`). Only findings with a `finding-events` `event`; does not create tickets, does not touch manually closed ones. `dry_run` by default, `max_transitions` (20), backoff on 429. [Card](plugins/ticket-sync.md) |
| `cti-sighting-push` | alert | Sighting in MISP (`/sightings/add`), OpenCTI (`stixSightingRelationshipAdd`), or TAXII 2.1 (STIX `sighting` objects) for the indicators found by `cti-ioc-match` (`iocs` and `findings` ports). `dry_run` by default; the token leaves only toward the URL the operator binds it to in `CTI_SIGHTING_PUSH_TARGETS`; `tlp` mandatory and never below the indicator's; allowed `kinds` (default `ioc-match`). Only the indicator with the asset count goes to the platform, never the assets. [Card](plugins/cti-sighting-push.md) |
| `defectdojo-push` | alert | Findings to DefectDojo with `reimport-scan` (default) or `import-scan` in the Generic Findings Import format, for the product/engagement/test specified by name; fingerprint in `unique_id_from_tool`, `close_old_findings` refused if the input is truncated, `dry_run`. Token from `api_token_env`. [Card](plugins/defectdojo-push.md) |
| `markdown-report` | transform | Markdown or text report from the findings: summary by severity, the most severe, detail per asset. Untrusted fields protected. `report` output for notify, email, or LLM. [Card](plugins/markdown-report.md) |
| `exec-brief` | transform | Executive brief in Markdown, HTML, and PDF (Noto Sans, ≤ 10 MiB) from the summaries of findings-report, sla-breaches, finding-events, and risk-score: new vs. resolved, SLA adherence against a target, MTTR by severity, backlog by owner, most at-risk assets, coverage, trend over the previous brief (node state). Template or LLM summary (numeric aggregates only, every number verified against the KPIs, otherwise template). Outputs `report`, `alert`, `html`, `attachment`, `kpi`. Emits no findings. [Card](plugins/exec-brief.md) |
| `ai-report` | transform | Technical and executive report from the findings with the help of an LLM (Anthropic or an OpenAI-compatible endpoint, like llm-triage): a management page (overall risk, priorities, counts by severity) and, for each finding, description, impact, evidence/PoC (`poc` port from poc-verify), and remediation. Output in Markdown, HTML, and PDF (Noto Sans, `pdffont`) plus a structured object. Counts and risk stay the scanners'; the model receives only aggregate numbers and reduced finding texts between nonce delimiters, and any number without a match causes the summary to be discarded and the template used. Without a key or with the provider down it uses the template and does not fail (unless `fail_on_error`); everything goes through netguard. Outputs `report`, `html`, `attachment`, `analysis`, `alert`. Emits no findings. [Card](plugins/ai-report.md) |
| `sarif-export` | transform | Findings in SARIF 2.1.0: one rule per kind+key, level from the severity, asset as a logical location (and URI if it is a URL), fingerprint in `partialFingerprints`. `report` output (JSON text, ≤ 12 MiB, the least severe dropped beyond `max_bytes`). Contacts no service. [Card](plugins/sarif-export.md) |
| `agent` | llm | Host-integrated node (`agent@builtin`, Eino): given a goal, an LLM (OpenAI or compatible endpoint, chosen in Settings) chooses which plugins from `allowed_tools` to call, only toward `targets` (verified on every target argument, without DNS). No `llm`, `alert`, or `exploit` among the tools, caps on turns, calls, and time, outputs delimited as untrusted data. Outputs `report`, `result` (trace of the steps), and the findings: on `findings` only if every tool looked at every destination, otherwise on `agent_findings`. [Card](plugins/agent.md) |
| `sla-breaches` | diff | Host-integrated node (`sla-breaches@builtin`): reads from history the findings open past the SLA policy deadline (Settings → SLA Deadlines; default critical 7, high 30, medium 90, low 180 days from `first_seen`, info with no deadline) and emits them as `sla-breach` findings, keyed by the source finding's fingerprint. Filters by severity, workflow, kind, and host; beyond `max_findings` (500, ≤ 5000) it emits no `findings`. With a cron trigger and `notify` it warns about the overdue items. Each overdue item carries the host's `owner`, `tags`, and `criticality`. [Card](plugins/sla-breaches.md) |
| `findings-report` | transform | Host-integrated node (`findings-report@builtin`): the report of the findings as they are now, with the config filters (workflow, host, kind, severity, tags, owner, criticality, triage, overdue), the comparison with `compare_days` days ago, and the ones resolved within `include_resolved_days`. Outputs `report` (Markdown), `html`, `attachment` (PDF, HTML, or CSV for notify email), `alert`, and `result` (the summary for exec-brief). It is a view: it emits no `findings`. With a cron trigger it produces the weekly report. [Card](plugins/findings-report.md) |
| `finding-events` | diff | Host-integrated node (`finding-events@builtin`): the engine runs it last, after recording the run's findings, and emits what the run changed in the history on `new`, `resolved`, `reopened`, `changed`, and `events` (empty ports not emitted), each finding with the host's `owner`, `tags`, and `criticality`, plus `result`. Emits no `findings`. With `notify` it warns only about what is new and closes PagerDuty incidents; with `list-ops` it routes by owner. [Card](plugins/finding-events.md) |
| `asset-meta-sync` | inventory | Host-integrated node (`asset-meta-sync@builtin`): writes owner, tags, and criticality of the Asset page's hosts from upstream rows (CSV, CMDB read with `http`). Only the `fields` fields (notes stay the console's), the same validation as the console, invalid rows discarded and reported, `criticality_map` to translate the source values, tags `merge` or `replace`; `dry_run`, `max_rows` (1000, ≤ 5000), and `max_changes` (200, ≤ 5000) beyond which it writes nothing. One transaction and one audit event per modified host. Emits no `findings`. [Card](plugins/asset-meta-sync.md) |
| `approval-gate` | transform | Host-integrated node (`approval-gate@builtin`): puts the run on hold (`WAITING`, persisted, survives restarts) until a person approves or rejects from the Approvals page (minimum role `operator` or `admin`, an optional list of SSO emails) or with a signed HMAC link, single-use and with an expiry (`signed_links`, requires `CHECKMATE_PUBLIC_URL`). The request is emitted on `pending` (to be connected to `notify`); then the same run continues, reusing what does not depend on the gate, and emits on `approved`, `rejected`, and `decision`. Expiry `timeout_hours` (72, ≤ 720) with `on_timeout` `reject` or `fail`. The links do not remain in the saved outputs. [Card](plugins/approval-gate.md) |
| `evidence-pack` | transform | Host-integrated node (`evidence-pack@builtin`): an evidence pack for an ISO 27001, NIS2, DORA (art. 8-10, 24-25), or PCI DSS v4.0.1 audit as a ZIP (≤ 10 MiB) with a summary PDF and CSVs of controls, open findings, those resolved in the period, accepted risks, SLA adherence, runs, and inventory coverage; evidence ≤ 2 KiB per finding, CSV cells neutralized. SHA-256 manifest signed with ed25519 using a dedicated key derived from the secrets key, verifiable with `GET /api/evidence-pack/public-key`. Control status from the `compliance` input (compliance-map report) or from the `compliance` findings in history. Audit support, not a certification; emits no findings. [Card](plugins/evidence-pack.md) |
| `exposure-graph` | transform | Host-integrated node (`exposure-graph@builtin`, absorbs cloud-attack-path): a graph of asset → weaknesses → relations from the open findings of all workflows (triage and host metadata), from the relations materialized at the end of the run (`relations` table), and from the run's `findings` and `relations` inputs. Paths from the internet (public IPs, `internet-exposure`, `internet-facing` tag, edges from the internet) to the crown jewels (criticality, `crown-jewel` tag, `target_kinds`): reachability and control edges, breadth-first traversal with `max_depth` ≤ 6, `max_paths`, timeout. One `attack-path` finding per entry point → target pair (`<entry fingerprint>/<target fingerprint>`, steps and `members` in evidence), a graph for the console, `paths` port. No `findings` beyond the caps. [Card](plugins/exposure-graph.md) |
| `llm-router` | llm | An LLM (Anthropic/OpenAI) chooses which downstream branches to activate. Scanned data reaches the model as delimited data. A risky port or a drift triggers `alert` even if the model does not choose it |
| `csv` | transform | Reads a CSV and iterates row by row |
| `split` | transform | Iterates over the elements of a list |
| `collect` | transform | Closes an iteration by collecting all passes into a list |
| `filter` | transform | Lets the data through only if the condition holds: `exists`, `not_empty`, `equals`, `contains`, and the comparisons `gt`, `gte`, `lt`, `lte` on numbers or severities (by rank). [Card](plugins/filter.md) |
| `list-ops` | transform | Operations on whole lists: where (including `epss >= 0.5`, `severity >= high`), select, dedup, sort (numeric on numbers, by rank on severities), reverse, slice, count. [Card](plugins/list-ops.md) |
| `extract` | transform | Extracts a field (e.g. `drift.host`) |
| `map-fields` | transform | Recomposes an object by selecting and renaming fields |
| `merge` | transform | Merges up to six inputs (`a`-`f`) into an object, one field per branch, with names chosen in `name_a`-`name_f`. [Card](plugins/merge.md) |
| `constant` | transform | Emits a fixed value |
| `cast` | transform | Converts the data's type: number, text, boolean, list, JSON |
| `template` | transform | Composes a string from the data's fields |
| `http` | transform | HTTP call to an external endpoint. Response ≤ 4 MiB, otherwise an error; cloud metadata blocked. Secrets only by environment variable name (`bearer_token_env`, `basic_password_env`, `secret_headers`, `secret_query`), each bound to the host in `HTTP_SECRET_HOSTS` (`NAME@host`; without a binding it does not start); with a secret, https only, no redirects, values stripped from errors and the response. [Card](plugins/http.md) |

### Console functions

- **nl-workflow-builder** (the workflow editor, "Describe" button): a request
  in Italian becomes a **draft** graph and cron via the Settings LLM, which
  receives the catalog of installed plugins (typed ports and config fields)
  and replies in structured output with the ID enum, or in JSON mode. The
  server validates it as at save time (plugins, config, ports and types, DAG,
  cron) plus explicit-only targets and secrets only as `*_env` names, with up
  to 2 repair rounds. It neither saves nor runs: the draft goes into the
  editor and is saved with the normal save. `POST /api/workflows/draft`.
  [Card](plugins/nl-workflow-builder.md)

### Shared libraries

These `plugins/` directories are libraries, not plugins: they have no manifest
or binary and are compiled into the plugins that use them.

- `plugins/xform`: paths and conditions of the transformation nodes, including
  the ordering comparisons (`gt`, `gte`, `lt`, `lte`, on numbers or severities
  by rank) of `filter` and `list-ops` and the numeric sorting of `sort`.
- `plugins/netguard`: the shared SSRF defense used by the network plugins.
- `plugins/enrich`: the library for the enrichment plugins (`kev-check`,
  `epss-score`, `exploit-intel`, `dnsbl-check`, `asn-lookup`, `threat-intel`,
  `greynoise`, `shodan-host`): passing findings downstream with the same
  fingerprint, `findings` emitted only if the upstream node looked and the
  source answered in full, validated assets, rate limiters, and keys from
  environment variables. `enrich.CVEsDi` reads the CVEs of `cve`,
  `package-vuln` and, from `evidence.cves`, of `scanner-vuln`,
  `vendor-advisory`, and `ssvc`. The rule is explained in
  [plugins/kev-check.md](plugins/kev-check.md#passaggio-dei-finding-e-proprietà).
- `plugins/consegna`: the library for the integration plugins (`jira-ticket`,
  `github-issue`, `siem-forward`, `markdown-report`): decoding of the incoming
  findings, secrets from environment variables, base URLs, HTTP with caps and
  retries, escaping. None of these plugins emits a `findings` output, which
  would make them the owner of the findings they forward.
- `plugins/findingkit`: the library for the plugins that work on upstream
  findings (reading from lists, `collect` and `merge`, deduplication with the
  host rule, globs, an asset's host).
- `plugins/cloudranges`: which cloud or CDN an IP belongs to (AWS, GCP, Azure
  Service Tags, Cloudflare, Fastly, Oracle Cloud). Public lists downloaded via
  netguard, in-memory cache with a TTL (default 24 hours, at most 7 days), an
  expired copy for up to 30 days and then an embedded snapshot regenerated with
  `go generate`; each list states where it comes from (`rete`, `cache`,
  `snapshot`) and why. Prefixes broader than /8 (IPv4) or /16 (IPv6)
  discarded. For surface-scope, dangling-dns, netblock-recon, edge-shield.
- `plugins/eol`: a client for the v1 API of
  [endoflife.date](https://endoflife.date) (MIT data, no key) with cache,
  alias, and slug redirects followed only within `/api/v1/products/`, an
  embedded table of the products the plugins look up, and version → cycle
  matching. An unknown product or a version with no cycle has no outcome:
  never "supported" from absence of data. For `eol-software` and `os-eol`.
- `plugins/ntlminfo`: NTLMSSP NEGOTIATE (including in SPNEGO), reading the
  CHALLENGE (NetBIOS and DNS name, domain, forest, version) from any buffer,
  anonymous AUTHENTICATE for the null session only, and Windows build →
  endoflife.date release (os-eol only if all releases with that build are out
  of support). Never NTLM responses or credentials. For smb-audit and
  remote-access-audit, then ad-ldap-audit and winrm-inventory.
- `plugins/secretmask`: masking (the token's public prefix and length, never
  the trailing part), `sha256` fingerprint with domain separation truncated to
  12 digits for the key `<rule>/.../<fingerprint>`, ruleset version in
  evidence, `Redigi` for texts and errors and `Trapela` for the tests. For
  js-secrets, repo-scan, iac-scan, scanner-import.
- `plugins/pdffont`: the Noto Sans font (SIL OFL 1.1) embedded once, with
  `Registra` for fpdf. Used by the host's PDF report (`services/report`) and
  `exec-brief`.
- `plugins/imagekit`: a validated image reference (docker grammar, never a
  flag), a netguard check of the registry before an external tool, registry
  credentials from environment variables bound to a single registry, netguard
  proxy variables, and execution with an output cap. For image-trust and
  sbom-generate.
- `plugins/sbomkit`: reading CycloneDX JSON 1.2-1.6 and SPDX JSON 2.2/2.3
  (components, purl, licenses) and translating purls into OSV ecosystems. For
  sbom-import and sbom-generate.
- `plugins/lockfilekit`: the parser for the lockfiles and manifests of
  lockfile-inventory (12 formats, OSV ecosystem, purl, unresolved versions),
  without I/O: it receives the file's bytes. For lockfile-inventory and
  repo-scan.

### Finding analysis

The analysis plugins (`risk-score`, `finding-correlate`, `compliance-map`,
`llm-root-cause`, `fp-likelihood`, `fair-quant`) emit only findings of their
own kinds and do not re-emit the upstream ones, which stay with the scanner
that produced them; `remediation-advisor` and `llm-triage` emit no findings;
`finding-filter` passes the filtered list on `kept`. The reason why is in
[plugin-dev/03-findings.md](plugin-dev/03-findings.md#plugin-che-arricchiscono-o-analizzano-i-finding).
A typical workflow:

```
nmap-scan ──findings──────────────────▶ risk-score ──prioritized──▶ remediation-advisor ──report──▶ notify
    └──result──▶ cve-lookup ──findings──▶ risk-score.findings_b
```

### Alerting on findings

`alert` sends nothing: it prepares an alert and lets it through above a
threshold, and `notify` does the delivery. It is not needed for findings: they
already have a severity, and `notify` receives them directly on the `findings`
port.

```
nmap-scan ──findings──▶ notify (channel: slack, url_env: NOTIFY_SLACK_URL, min_severity: high)
```

`alert` remains for data without severity, such as a drift:

```
baseline-diff ──drift──▶ alert (severity: high) ──alert──▶ notify
```

Details in [plugins/notify.md](plugins/notify.md) and
[plugins/alert.md](plugins/alert.md).

### Alerting only about what's new, by owner

Connected directly to the scanner, `notify` receives **all** the findings seen
in the run, even those open for months. The host-integrated node
`finding-events` (`finding-events@builtin`), instead, emits what the run
changed in the history: ports `new`, `resolved`, `reopened`, `changed`, all
together on `events` (each with the `event` field), and a summary on `result`.
Empty ports are not emitted, so a `notify` connected to `resolved` fires only
when something has been resolved. Each finding carries its host's `owner`,
`tags`, and `criticality` (Asset page), and `list-ops` with `where` routes by
owner.

The engine runs `finding-events` **last**, when the rest of the run is
finished, and just before it records the findings collected so far with the
usual rules (it resolves only if the outcomes succeeded and the node that
produced the finding looked); at the end of the run the full recording does not
duplicate the events. The node goes outside the loops (after `collect` is
fine).

A complete example, with an hourly cron trigger: the site's hosts have
`owner: team-web` and the API ones `owner: team-api` in the Asset page.

```
http-headers ─findings─▶ finding-events ─events─▶ list-ops (where owner equals team-web) ─out─▶ notify (Slack team web)
                                         ├─events─▶ list-ops (where owner equals team-api) ─out─▶ notify (Slack team API)
                                         └─events─▶ notify (channel: pagerduty, min_severity: critical)
```

- `finding-events`: `{"min_severity": "medium", "ignore_evidence": true}`;
- `list-ops`: `{"op": "where", "key": "owner", "cmp": "equals", "value": "team-web"}`;
- `notify` Slack: `{"channel": "slack", "url_env": "SLACK_TEAM_WEB_URL"}`;
- `notify` PagerDuty: `{"channel": "pagerduty", "routing_key_env": "PAGERDUTY_ROUTING_KEY", "min_severity": "critical"}`.

On the first run each team receives its own problems (`new`). On later runs,
with no changes, `events` is absent and no `notify` fires. When the web team
fixes a header, the next run resolves it: their channel receives
`checkmate: 1 finding risolti (…)` with the line `:white_check_mark:
*risolto*`, and PagerDuty receives a `resolve` with the same `dedup_key` as the
trigger (the fingerprint) that closes the incident. Details in
[plugins/finding-events.md](plugins/finding-events.md).
