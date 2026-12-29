package test

// ricetteR1R5 costruisce le ricette R1..R5 della roadmap (sezione 5).
// Fratello di recipes_catalogo_test.go, per tenere ogni file <=200 righe.
func ricetteR1R5() []*ricetta {
	var out []*ricetta

	// R1. EASM continuo con allarme sul nuovo.
	out = append(out, nuova("R1 EASM").
		n("cmdb", "cmdb-import", `{"source":"csv","iterate":false}`).
		n("sub", "subdomain-enum", `{"domain":"example.com","iterate":false}`).
		n("netblock", "netblock-recon", `{"seeds":["AS64500"]}`).
		n("cloud", "cloud-inventory", `{"provider":"aws","iterate":false}`).
		n("ct", "ct-monitor", `{"domains":["example.com"]}`).
		n("discovery", "merge", `{"name_a":"subdomains","name_b":"netblocks","name_c":"cloud","name_d":"ct"}`).
		n("scope", "surface-scope", `{"domains":["example.com"],"cidrs":["203.0.113.0/24"],"derive_urls":true,"iterate":false}`).
		n("host", "split", "").
		n("ports", "port-scan", "").
		n("banner", "banner-grab", "").
		n("tls", "tls-check", "").
		n("url", "split", "").
		n("crawl", "web-crawl", "").
		n("fingerprint", "web-fingerprint", "").
		n("cve", "cve-lookup", "").
		n("ssvc", "vuln-priority-intel", "").
		n("risk", "risk-score", "").
		n("events", nodoEventi, `{"min_severity":"medium"}`).
		n("notify", "notify", `{"channel":"slack","url_env":"SLACK_WEBHOOK_URL"}`).
		e("sub.subdomains", "discovery.a").
		e("netblock.names", "discovery.b").
		e("cloud.hosts", "discovery.c").
		e("ct.new_names", "discovery.d").
		e("discovery.out", "scope.sources").
		e("cmdb.assets", "scope.inventory").
		e("scope.hosts", "host.in").
		e("host.out", "ports.host", "tls.host").
		e("ports.result", "banner.target").
		e("scope.urls", "url.in").
		e("url.out", "crawl.url").
		e("crawl.page", "fingerprint.url").
		e("fingerprint.services", "cve.services").
		e("cve.findings", "ssvc.findings").
		e("ssvc.findings", "risk.findings").
		e("scope.findings", "events.findings").
		e("events.new", "notify.findings"))

	// R2. Patch management threat-informed: una catena di arricchimento per
	// ramo (Linux da SSH, Windows da WinRM), unite in vuln-priority-intel
	// con expected_inputs, così un ramo che non arriva non fa risolvere i
	// finding dell'altro.
	out = append(out, nuova("R2 patch").
		n("cmdb", "cmdb-import", `{"source":"servicenow","iterate":false}`).
		n("meta", "asset-meta-sync@builtin", `{"fields":["owner","tags","criticality"]}`).
		n("linux", "split", "").
		n("ssh", "ssh-host-inventory", `{"username":"audit","private_key_env":"SSH_AUDIT_KEY"}`).
		n("osv_linux", "osv-lookup", "").
		n("col_linux", "collect", "").
		n("kev_linux", "kev-check", "").
		n("epss_linux", "epss-score", "").
		n("exploit_linux", "exploit-intel", "").
		n("ad", "ad-ldap-audit", `{"url":"ldaps://dc01.example.com:636"}`).
		n("windows", "split", "").
		n("winrm", "winrm-inventory", "").
		n("osv_windows", "osv-lookup", "").
		n("col_windows", "collect", "").
		n("kev_windows", "kev-check", "").
		n("epss_windows", "epss-score", "").
		n("exploit_windows", "exploit-intel", "").
		n("ssvc", "vuln-priority-intel", `{"expected_inputs":2}`).
		n("risk", "risk-score", "").
		n("sla", "sla-breaches@builtin", `{"min_severity":"high"}`).
		n("jira", "jira-ticket", `{"project":"OPS"}`).
		n("events", nodoEventi, "").
		n("sync", "ticket-sync", `{"provider":"jira"}`).
		e("cmdb.meta", "meta.rows").
		e("cmdb.hosts", "linux.in").
		e("linux.out", "ssh.host").
		e("ssh.packages", "osv_linux.packages").
		e("osv_linux.findings", "col_linux.in").
		e("col_linux.out", "kev_linux.findings").
		e("kev_linux.findings", "epss_linux.findings").
		e("epss_linux.findings", "exploit_linux.findings").
		e("exploit_linux.findings", "ssvc.findings").
		e("ad.computers", "windows.in").
		e("windows.out", "winrm.host").
		e("winrm.software", "osv_windows.packages").
		e("osv_windows.findings", "col_windows.in").
		e("col_windows.out", "kev_windows.findings").
		e("kev_windows.findings", "epss_windows.findings").
		e("epss_windows.findings", "exploit_windows.findings").
		e("exploit_windows.findings", "ssvc.findings_b").
		e("ssvc.findings", "risk.findings").
		e("sla.findings", "jira.findings").
		e("events.resolved", "sync.resolved"))

	// R3. Postura cloud verificata fino al ticket.
	out = append(out, nuova("R3 cloud").
		n("cspm", "cspm-check", `{"provider":"aws"}`).
		n("exposed", "split", "").
		n("ports", "port-scan", "").
		n("ssh", "ssh-audit", "").
		n("col", "collect", "").
		n("cloud", "cloud-inventory", `{"provider":"aws","iterate":false}`).
		n("dangling", "dangling-dns", "").
		n("corr", "finding-correlate", `{"expected_inputs":3}`).
		n("compliance", "compliance-map", `{"frameworks":["cis","nis2"]}`).
		n("snow", "servicenow-ticket", "").
		n("events", nodoEventi, "").
		n("sync", "ticket-sync", `{"provider":"servicenow"}`).
		e("cspm.exposed", "exposed.in").
		e("exposed.out", "ports.host").
		e("ports.result", "ssh.host").
		e("ssh.findings", "col.in").
		e("cloud.assets", "dangling.hosts").
		e("col.out", "corr.findings", "compliance.findings").
		e("dangling.findings", "corr.findings_b", "compliance.findings_b").
		e("cspm.findings", "corr.findings_c", "compliance.findings_c").
		e("corr.findings", "snow.findings").
		e("events.resolved", "sync.resolved"))

	// R4. Supply chain dal repository alla PR.
	out = append(out, nuova("R4 supply chain").
		n("repo", "repo-scan", `{"repository":"https://github.com/acme/shop"}`).
		n("osv", "osv-lookup", "").
		n("kev", "kev-check", "").
		n("ssvc", "vuln-priority-intel", "").
		n("dry", "remediation-pr", `{"mode":"dry_run"}`).
		n("gate", nodoApprovazione, `{"title":"PR di remediation","approver_role":"admin"}`).
		n("apply", "remediation-pr", `{"mode":"apply"}`).
		n("iac", "iac-scan", "").
		n("sarif", "sarif-export", "").
		n("issue", "github-issue", "").
		n("js", "js-secrets", `{"url":"https://shop.example.com/"}`).
		n("corr", "finding-correlate", `{"expected_inputs":2}`).
		e("repo.packages", "osv.packages").
		e("osv.findings", "kev.findings").
		e("kev.findings", "ssvc.findings").
		e("ssvc.matched", "dry.findings").
		e("dry.plan", "gate.in").
		e("gate.approved", "apply.plan").
		e("iac.findings", "sarif.findings", "issue.findings").
		e("repo.findings", "corr.findings").
		e("js.findings", "corr.findings_b"))

	// R5. Dal cluster alla CVE sfruttata.
	out = append(out, nuova("R5 cluster").
		n("k8s", "k8s-audit", `{"kubeconfig_env":"KUBECONFIG_AUDIT","iterate":false}`).
		n("image", "split", "").
		n("trivy", "container-scan", "").
		n("trust", "image-trust", "").
		n("kev", "kev-check", "").
		n("col_vuln", "collect", "").
		n("col_trust", "collect", "").
		n("registry", "registry-audit", `{"provider":"ghcr","organization":"acme","iterate":false}`).
		n("shadow", "expect", `{"key":"reference","ignore_missing":true}`).
		n("alert", "alert", "").
		n("weak", "merge", `{"name_a":"k8s","name_b":"vulns","name_c":"trust"}`).
		n("graph", "exposure-graph@builtin", `{"source":"both"}`).
		n("pager", "notify", `{"channel":"pagerduty","routing_key_env":"PAGERDUTY_ROUTING_KEY"}`).
		e("k8s.images", "image.in", "shadow.actual").
		e("image.out", "trivy.image", "trust.image").
		e("trivy.findings", "kev.findings").
		e("kev.findings", "col_vuln.in").
		e("trust.findings", "col_trust.in").
		e("registry.images", "shadow.expected").
		e("shadow.drift", "alert.drift").
		e("k8s.findings", "weak.a").
		e("col_vuln.out", "weak.b").
		e("col_trust.out", "weak.c").
		e("weak.out", "graph.findings").
		e("k8s.relations", "graph.relations").
		e("graph.findings", "pager.findings"))

	return out
}
