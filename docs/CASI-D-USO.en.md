# Use cases and coverage

What checkmate is asked to do as a centralized scanner, and how much of it is
covered today. Status:

- **Covered**: it's there, with automated tests; where noted, also tried live
  (public blog, docker test stack).
- **Partial**: it works, with limits written in the notes column.
- **Missing**: not done, or only with work outside checkmate.

"With tests" means integration tests on SQLite and MySQL 5.7; Postgres was not
tried with this round's features.

## External surface (EASM)

| # | Use case | How | Status | Notes |
|---|---|---|---|---|
| 1 | Discover the organization's exposed domains, subdomains, IPs and services | `subdomain-enum`, `ct-monitor`, `netblock-recon`, `cloud-inventory`, `internet-search-discovery`, `surface-scope` → inventory (assets *to be confirmed*) | Covered | Discovered hosts enter the inventory as `discovered` and are not scanned until a person confirms them |
| 2 | Periodic scan of all confirmed assets with a given tag | Trigger on assets (`asset_tag`, minimum criticality) over a playbook | Covered | One run per asset, `TRIGGER_ASSET_CONCURRENCY` in parallel |
| 3 | Subdomain takeover, dangling DNS, lookalike domains | `subdomain-takeover`, `dangling-dns`, `lookalike-domains` | Covered | |
| 4 | Expiring or weak certificates, unexpected changes | `tls-check`, `tls-deep`, `change-watch`, `ct-monitor` | Covered | |
| 5 | Mail: SPF, DMARC, MTA-STS, blocklists | `dns-mail`, `smtp-check`, `dnsbl-check` | Covered | |

## Network and host vulnerabilities

| # | Use case | How | Status | Notes |
|---|---|---|---|---|
| 6 | Exposed ports and services, compared against the expected | `port-scan`, `nmap-scan`, `banner-grab`, `baseline-diff` | Covered | |
| 7 | Weak protocols without credentials (SSH, SMB, RDP, LDAP, SNMP, IPMI, OT) | `ssh-audit`, `smb-audit`, `remote-access-audit`, `ad-ldap-audit`, `snmp-check`, `printer-bmc-audit`, `ot-identify` | Covered | |
| 8 | Scanning segmented internal networks from a central point | — | **Missing** | Everything starts from the server: no remote scanners or agents inside the networks. Today you need one instance per segment |
| 9 | Authenticated inventory of Linux and Windows hosts and their CVEs | `ssh-host-inventory`, `winrm-inventory` → `osv-lookup`, `kev-check`, `epss-score` | Covered | Credentials as server environment variables, bound to hosts (`PLUGIN_SECRET_HOSTS`) and teams (`PLUGIN_SECRET_TEAMS`). No external vault (HashiCorp, cloud) |
| 10 | Merge results from scanners the company already has | `scanner-import` (Nessus, OpenVAS, Qualys…) | Covered | |
| 11 | Priority: what to fix first | `kev-check`, `epss-score`, `exploit-intel`, `vuln-priority-intel` (SSVC), `risk-score`, `fair-quant` | Covered | |

## Applications and code

| # | Use case | How | Status | Notes |
|---|---|---|---|---|
| 12 | DAST of a public site | `zap-baseline` (passive), `nuclei-scan`, `http-headers`, `http-exposure`, `content-discovery`, `web-misconfig`, `js-secrets` | Covered | Tried live on the blog |
| 13 | Authenticated DAST (behind login) and active scanning | — | **Partial** | ZAP only passive baseline, with no login context; nuclei with static headers. No active scan |
| 14 | Dependencies, images, IaC, secrets in repositories | `lockfile-inventory`, `sbom-import`/`sbom-generate`, `container-scan`, `iac-scan`, `repo-scan`, `image-trust` | Covered | trivy in the rootfs |
| 15 | CI pipeline that launches a scan and stops on critical findings | Console API token for the team → `POST /api/workflows/:id/run` → findings for the run (`run_id`), `sarif-export` | Covered | The run is synchronous in the response; for long runs read `GET /api/runs/:id`. No ready-made CLI or action |
| 16 | Automated update PRs | `remediation-pr` | Covered | Only `package-vuln` |

## Cloud and Kubernetes

| # | Use case | How | Status | Notes |
|---|---|---|---|---|
| 17 | Posture of a cloud account | `cspm-check` | **Partial** | AWS only (17 CIS controls); Azure and GCP missing |
| 18 | Kubernetes cluster | `k8s-audit`, `cloudnative-exposure` | Covered | Read-only |
| 19 | Attack paths across different inventories | `exposure-graph` over the materialized relationships | Covered | |

## Process, governance and audit

| # | Use case | How | Status | Notes |
|---|---|---|---|---|
| 20 | Triage: false positive, risk accepted with an expiry, assignee, history | Finding page, `PATCH /api/findings/:id/triage`, bulk triage | Covered | |
| 21 | SLAs per severity and alerts on overdue items | Settings → SLA deadlines, `sla-breaches` | Covered | |
| 22 | Tickets with automatic close and reopen | `jira-ticket`, `servicenow-ticket`, `github-issue`, `ticket-sync` | Covered | |
| 23 | Notifications and SIEM | `notify` (Slack, Teams, email, webhook), `siem-forward`, `defectdojo-push` | Covered | |
| 24 | Approval before an invasive scan | `approval-gate`, single-use signed links | Covered | |
| 25 | What changed from one run to the next | Run page, run-to-run comparison, `finding-events` | Covered | Tried live |
| 26 | Reports for management and for audit | `exec-brief` (PDF), `findings-report`, `compliance-map`, signed `evidence-pack` | Covered | The compliance mapping is indicative |
| 27 | Who did what | Audit log of every change, with user, role or token | Covered | |
| 28 | Target authorization: scan only what is ours | Authorized scopes per team (`allow` rules with `targets`) and `off`/`log`/`enforce` modes per team (`/api/admin/policy/modes`, with the section in the console's Policy card), checked by the policy before every node and every agent tool and enforced by netguard on the plugin's connections (`Input.NetScope`); confirmed inventory + triggers on assets; `NETGUARD_BLOCK_PRIVATE` | **Done** (with limits) | Two levels. Before the node, the policy checks the targets declared in the config and in the inputs, on the text and without DNS. Then the node receives the scopes, and netguard rejects in `enforce` (or writes to the log in `log`) any connection toward a host outside them: redirects, followed links, discovered hosts and input values read only by the plugin (`name`, `domain`) included, even from the external tools' proxy. No host is always allowed, except the system resolvers: a plugin's fixed APIs must go into the scopes (`log` shows them in the log). Limits: netguard is cooperative (it applies to connections opened with netguard); a `raw_network` plugin (raw sockets, nmap) in `enforce` starts only with all its targets declared in the scopes, and its connections outside netguard are watched by no one; a `.so` in `enforce` does not start. It applies to the `net:private` plugins of team workflows and of common workflows launched by people working for a team; `net:public`-only plugins are not checked, and for `writes:external` ones the config is checked but not the inputs (netguard stops them anyway outside the scopes) |
| 29 | Maintenance windows, no scans during working hours | `deny` policy rules with `windows` (`"lun-ven 08:00-19:00 Europe/Rome"`, timezone mandatory) and, conversely, `outside_windows` (always deny except during maintenance), per team and effect (`intrusive`), from the Policy card or `/api/admin/policy/rules`; `approval` rules (same form, also with windows: "during working hours the go-ahead is needed") that suspend the node with a request on the Approvals page; the trigger's cron expression | **Done** (with limits) | Approval from policy: the node does not start and the run is WAITING until an operator or an admin **different from the one who launched it** decides (72 hours, then the node fails); it applies to that run, node, round, config and targets, and on resumption the policy is re-evaluated (rule removed: it starts without asking; turned into `deny`: deny). No signed links or notification for these requests; agent calls that would require an approval are denied. Central blackout: the window is evaluated at the time each node starts (even after an approval, and for every agent call), with the timezone's clock: at DST changes the skipped hours do not exist and the doubled ones count twice. A cron that falls inside the window makes the denied nodes fail with reason `(finestra …)`: no automatic rescheduling, and a node already started does not stop when the window opens. The per-target bandwidth limit is missing |

## Organization with multiple teams

| # | Use case | How | Status | Notes |
|---|---|---|---|---|
| 30 | Each team sees only its own assets, workflows, runs and findings | `OIDC_TEAM_GROUP_PREFIX`, scoping by ID and lists | Covered | Two independent reviews, with the fixes; integration tests on scope, reports, internal nodes, common runs |
| 31 | Common playbooks written by central security, launched by teams | Common workflows (empty team), playbook import per team | Covered | Teams do not launch the common ones with nodes that read everyone's data, and do not see their runs |
| 32 | A team's automations (CI, scripts) | Console API token with `per_team` | Covered | New in this round |
| 33 | A team's credentials inaccessible to the others | `PLUGIN_SECRET_TEAMS` | Covered | New in this round. The LLM providers' fixed keys stay common |
| 34 | Someone who leaves the company or changes team loses access immediately | Re-check with the IdP every `OIDC_REVALIDATE`, logout at the IdP, closing sessions from admin, token revocation | Covered | New in this round. Requires an IdP that provides the refresh token |
| 35 | The same host in two teams (e.g. a shared server) | — | **Partial** | A host is an asset of a single team; another team scans it from its workflows but without an owner, tag and criticality |

## Operations

| # | Use case | How | Status | Notes |
|---|---|---|---|---|
| 36 | Production database | Postgres or MySQL | **Partial** | Integration suite green on MySQL 5.7 and SQLite; on Postgres to be repeated (in this session Docker would not start) |
| 37 | High availability, multiple instances | Trigger turns with a DB lease, conditional writes | **Partial** | Designed for multiple instances, never tried with two real instances |
| 38 | Backup and restore | `checkmate backup`/`restore`, `GET /api/admin/backup` | Covered | Restore still to be tried in the real environment |
| 39 | Monitoring | Prometheus `/metrics`, `/health` | Covered | Alerts still to be written (examples in OPERATIONS.md) |
| 40 | Load: thousands of assets and runs | Caps on lists, pruned output, run findings in memory | **Partial** | No load testing |

## The gaps, in order

1. **Remote scanners** (8): the biggest limit for centralized use in
   segmented networks.
2. **Target authorization** (28): the per-team scopes are enforced, before the
   node and at the connection (netguard). What remains are the plugins that do
   networking outside netguard: `raw_network` must be declared in the included
   plugins (nmap-scan, lan-discovery…), and only a per-plugin network namespace
   would close them off entirely.
3. **Operations proof** (36, 37, 40): Postgres, two instances, load.
4. **Authenticated DAST** (13) and **Azure/GCP CSPM** (17).
5. **Hosts shared across teams** (35); for maintenance windows (29) what
   remains is rescheduling runs that fall inside a window and the per-target
   bandwidth limit.
