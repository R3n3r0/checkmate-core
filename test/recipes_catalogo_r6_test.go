package test

// ricetteR6R11 costruisce le ricette R6..R11 della roadmap (sezione 5).
// Fratello di recipes_catalogo_test.go, per tenere ogni file <=200 righe.
func ricetteR6R11() []*ricetta {
	var out []*ricetta

	// R6. Web e API in profondità: un giro per sito.
	out = append(out, nuova("R6 web").
		n("sub", "subdomain-enum", `{"domain":"example.com","iterate":false}`).
		n("scope", "surface-scope", `{"domains":["example.com"],"derive_urls":true,"iterate":false}`).
		n("site", "split", "").
		n("crawl", "web-crawl", `{"iterate":false}`).
		n("headers", "http-headers", "").
		n("misconfig", "web-misconfig", "").
		n("auth", "auth-surface", "").
		n("js", "js-secrets", "").
		n("api", "api-surface", "").
		n("zap", "zap-baseline", "").
		n("web", "merge", "").
		n("col_web", "collect", "").
		n("oidc", "oidc-audit", `{"url":"https://sso.example.com/"}`).
		n("edge", "edge-shield", "").
		n("origin", "split", "").
		n("nuclei", "nuclei-scan", "").
		n("col_nuclei", "collect", "").
		n("other", "merge", "").
		n("corr", "finding-correlate", `{"expected_inputs":2}`).
		n("risk", "risk-score", "").
		n("jira", "jira-ticket", `{"project":"APPSEC"}`).
		e("sub.subdomains", "scope.sources").
		e("scope.urls", "site.in").
		e("site.out", "crawl.url", "headers.url", "misconfig.url", "auth.url", "js.url", "api.url", "zap.target").
		e("crawl.pages", "auth.pages").
		e("js.endpoints", "api.endpoints").
		e("api.spec", "zap.spec").
		e("headers.findings", "web.a").
		e("misconfig.findings", "web.b").
		e("auth.findings", "web.c").
		e("js.findings", "web.d").
		e("api.findings", "web.e").
		e("zap.findings", "web.f").
		e("web.out", "col_web.in").
		e("scope.hosts", "edge.hosts").
		e("edge.unprotected", "origin.in").
		e("origin.out", "nuclei.target").
		e("nuclei.findings", "col_nuclei.in").
		e("col_nuclei.out", "other.a").
		e("oidc.findings", "other.b").
		e("col_web.out", "corr.findings", "risk.findings").
		e("other.out", "corr.findings_b", "risk.findings_b").
		e("corr.findings", "risk.findings_c").
		e("risk.findings", "jira.findings"))

	// R7. Rete interna Windows e copertura EDR.
	out = append(out, nuova("R7 windows").
		n("ad", "ad-ldap-audit", `{"url":"ldaps://dc01.example.com:636"}`).
		n("host", "split", "").
		n("ports", "port-scan", `{"ports":"445,139,3389,5900"}`).
		n("smb", "smb-audit", "").
		n("remote", "remote-access-audit", "").
		n("lateral", "merge", `{"name_a":"smb","name_b":"remote"}`).
		n("col_lateral", "collect", "").
		n("col_smb", "collect", "").
		n("lan", "lan-discovery", `{"mode":"passive"}`).
		n("coverage", "endpoint-coverage", `{"source":"defender"}`).
		n("uncovered", "split", "").
		n("nmap", "nmap-scan", "").
		n("cve", "cve-lookup", "").
		n("kev", "kev-check", "").
		n("col_cve", "collect", "").
		n("corr", "finding-correlate", `{"expected_inputs":3}`).
		n("risk", "risk-score", "").
		n("snow", "servicenow-ticket", "").
		e("ad.computers", "host.in", "coverage.computers").
		e("host.out", "ports.host", "smb.host", "remote.host").
		e("ports.open_ports", "smb.open_ports", "remote.open_ports").
		e("smb.findings", "lateral.a").
		e("remote.findings", "lateral.b").
		e("lateral.out", "col_lateral.in").
		e("smb.hosts", "col_smb.in").
		e("col_smb.out", "coverage.discovered").
		e("coverage.uncovered", "uncovered.in").
		e("uncovered.out", "nmap.host").
		e("nmap.services", "cve.services").
		e("cve.findings", "kev.findings").
		e("kev.findings", "col_cve.in").
		e("col_lateral.out", "corr.findings", "risk.findings").
		e("lan.findings", "corr.findings_b").
		e("col_cve.out", "corr.findings_c", "risk.findings_b").
		e("corr.findings", "risk.findings_c").
		e("risk.findings", "snow.findings"))

	// R8. Consolidamento multi-scanner.
	out = append(out, nuova("R8 multi-scanner").
		n("pull", "http", `{"url":"https://cloud.tenable.com/workbenches/export","headers_env":{"X-ApiKeys":"TENABLE_KEYS"}}`).
		n("import", "scanner-import", `{"format":"nessus"}`).
		n("csaf", "csaf-advisory", `{"vex":true}`).
		n("filter", "finding-filter", "").
		n("ssvc", "vuln-priority-intel", "").
		n("risk", "risk-score", "").
		n("dojo", "defectdojo-push", "").
		n("jira", "jira-ticket", `{"project":"VULN"}`).
		n("events", nodoEventi, "").
		n("sync", "ticket-sync", `{"provider":"jira"}`).
		e("pull.out", "import.report").
		e("import.assets", "csaf.inventory").
		e("import.findings", "filter.findings").
		e("csaf.vex_rules", "filter.rules").
		e("filter.kept", "ssvc.findings", "dojo.findings").
		e("ssvc.findings", "risk.findings").
		e("risk.findings", "jira.findings").
		e("events.resolved", "sync.resolved"))

	// R9. Brand e igiene DNS.
	out = append(out, nuova("R9 brand").
		n("sub", "subdomain-enum", `{"domain":"example.com","iterate":false}`).
		n("lookalike", "lookalike-domains", `{"domain":"example.com"}`).
		n("ct", "ct-monitor", `{"domains":["example.com"]}`).
		n("dangling", "dangling-dns", "").
		n("takeover", "subdomain-takeover", "").
		n("dns", "merge", `{"name_a":"dangling","name_b":"takeover"}`).
		n("corr", "finding-correlate", `{"expected_inputs":3}`).
		n("events", nodoEventi, "").
		n("teams", "notify", `{"channel":"teams","url_env":"TEAMS_WEBHOOK_URL"}`).
		n("legal", "jira-ticket", `{"project":"LEGAL"}`).
		e("sub.subdomains", "dangling.hosts", "takeover.hosts").
		e("dangling.findings", "dns.a").
		e("takeover.findings", "dns.b").
		e("lookalike.findings", "corr.findings").
		e("ct.findings", "corr.findings_b").
		e("dns.out", "corr.findings_c").
		e("corr.findings", "events.findings").
		e("events.new", "teams.findings", "legal.findings"))

	// R10. Governance mensile e audit: due workflow, il brief mensile e il
	// pacchetto trimestrale, che legge dallo storico i finding compliance di
	// compliance-map nei workflow di scansione (come R3).
	out = append(out, nuova("R10 brief mensile").
		n("report", "findings-report@builtin", `{"compare_days":30}`).
		n("sla", "sla-breaches@builtin", "").
		n("events", nodoEventi, "").
		n("brief", "exec-brief", "").
		n("email", "notify", `{"channel":"email","smtp_host":"smtp.example.com","to":["ciso@example.com"]}`).
		e("report.result", "brief.summary").
		e("sla.result", "brief.sla").
		e("events.result", "brief.events").
		e("brief.attachment", "email.attachment").
		e("brief.alert", "email.alert"))
	out = append(out, nuova("R10 evidenze trimestrali").
		n("pack", "evidence-pack@builtin", `{"framework":"nis2","period_days":90}`).
		n("email", "notify", `{"channel":"email","smtp_host":"smtp.example.com","to":["audit@example.com"]}`).
		e("pack.attachment", "email.attachment"))

	// R11. Ciclo CTI.
	out = append(out, nuova("R11 CTI").
		n("cloud", "cloud-inventory", `{"provider":"aws","iterate":false}`).
		n("host", "split", "").
		n("tls", "tls-check", "").
		n("col", "collect", "").
		n("ioc", "cti-ioc-match", `{"platform":"misp"}`).
		n("pager", "notify", `{"channel":"pagerduty","routing_key_env":"PAGERDUTY_ROUTING_KEY"}`).
		n("sighting", "cti-sighting-push", `{"dry_run":true}`).
		e("cloud.hosts", "host.in").
		e("host.out", "tls.host").
		e("tls.findings", "col.in").
		e("col.out", "ioc.findings").
		e("ioc.findings", "pager.findings", "sighting.findings").
		e("ioc.iocs", "sighting.iocs"))

	return out
}
