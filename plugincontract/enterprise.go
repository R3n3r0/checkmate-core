package plugincontract

// NomiEnterprise elenca i nomi dei plugin dell'edizione enterprise di
// checkmate (edizione commerciale separata; vedi NOTICE e docs). Non sono
// presenti in questa edizione open, ma restano nomi di plugin reali del
// prodotto: le catene d'esempio dei plugin core che li citano descrivono il
// workflow completo e restano valide come documentazione. I validatori degli
// esempi (plugins/examplekit, plugins/manifestcheck) uniscono questo catalogo
// ai nomi scoperti sul filesystem.
var NomiEnterprise = []string{
	// Connettori a sistemi aziendali
	"jira-ticket", "servicenow-ticket", "defectdojo-push", "siem-forward",
	"ticket-sync", "scanner-import", "cmdb-import", "sarif-export", "sbom-import",
	// Threat intelligence commerciale
	"shodan-host", "greynoise", "exploit-intel", "cti-ioc-match",
	"cti-sighting-push", "breach-check", "leak-exposure-monitor",
	"ransomware-watch", "ct-monitor", "lookalike-domains", "csaf-advisory",
	// Cloud, container e IaC
	"cloud-inventory", "cloudnative-exposure", "cspm-check", "k8s-audit",
	"container-scan", "registry-audit", "iac-scan", "image-trust",
	"sbom-generate",
	// Identità e infrastruttura interna
	"ad-ldap-audit", "oidc-audit", "auth-surface", "smb-audit",
	"winrm-inventory", "remote-access-audit", "ssh-audit", "printer-bmc-audit",
	"ot-identify", "snmp-check",
	// Compliance e AI
	"compliance-map", "fair-quant", "exec-brief", "llm-triage",
	"llm-root-cause", "ai-report", "llm-router", "agent-audit", "mcp-audit",
}
