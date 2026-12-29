package main

import (
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// Banner OpenSSH di Debian 12 con la revisione corretta: proposta con la
// probabilita' ridotta del banner.
func TestBannerDebianCorretto(t *testing.T) {
	prepara(t)
	fs := []plugincontract.Finding{
		{Asset: "10.0.0.5", Kind: "cve", Key: "CVE-2024-6387", Severity: "high", Title: "OpenSSH 9.2p1: CVE-2024-6387", Port: 22, Protocol: "tcp",
			Evidence: map[string]any{"cpe": "cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*"}},
		{Asset: "10.0.0.6", Kind: "cve", Key: "CVE-2024-6387", Severity: "high", Title: "OpenSSH 9.2p1: CVE-2024-6387", Port: 22, Protocol: "tcp",
			Evidence: map[string]any{"cpe": "cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*"}},
		{Asset: "10.0.0.5", Kind: "open-port", Key: "tcp/22", Title: "22/tcp"},
	}
	servizi := []any{
		map[string]any{"host": "10.0.0.5", "port": 22, "product": "OpenSSH", "version": "9.2p1 Debian 2+deb12u3", "extra_info": "protocol 2.0"},
		map[string]any{"host": "10.0.0.6", "port": 22, "product": "OpenSSH", "version": "9.2p1 Debian 2+deb12u2"},
	}
	out := esegui(t, map[string]any{"min_likelihood": 0.7}, map[string]any{
		"findings": plugincontract.FindingsData(fs), "services": servizi,
	}, nil)
	ass := perKey(righe(t, out.Data["assessments"]))
	a := ass["10.0.0.5|CVE-2024-6387"]
	if a["verdict"] != esitoCorretto || a["likelihood"] != 0.75 || a["version_source"] != origineBanner || a["distro"] != "debian:12" {
		t.Fatalf("10.0.0.5: %v", a)
	}
	b := ass["10.0.0.6|CVE-2024-6387"]
	if b["verdict"] != esitoAffetto || b["proposed"] != false {
		t.Fatalf("10.0.0.6 (deb12u2 < deb12u3): %v", b)
	}
	fc := finding(t, out.Data["findings"])
	if len(fc) != 1 || fc[0].Kind != kindCandidato || fc[0].Key != "cve/CVE-2024-6387" || fc[0].Asset != "10.0.0.5" || fc[0].Severity != "info" {
		t.Fatalf("fp-candidate: %+v", fc)
	}
	if fc[0].Evidence["origin_fingerprint"] != fs[0].Fingerprint() || fc[0].Evidence["proposed_triage"] != "false_positive" {
		t.Fatalf("evidence: %v", fc[0].Evidence)
	}
	if strings.Contains(fc[0].Title, "0.75") {
		t.Fatalf("la probabilità non va nel titolo: %s", fc[0].Title)
	}
	pr := righe(t, out.Data["proposals"])
	if len(pr) != 1 || pr[0]["fingerprint"] != fs[0].Fingerprint() || !strings.Contains(pr[0]["reason"].(string), "1:9.2p1-2+deb12u3") {
		t.Fatalf("proposals: %v", pr)
	}
	// Con la soglia di default (0.8) il banner non basta.
	azzeraCache()
	out = esegui(t, map[string]any{}, map[string]any{"findings": plugincontract.FindingsData(fs), "services": servizi}, nil)
	if fc := finding(t, out.Data["findings"]); len(fc) != 0 {
		t.Fatalf("con min 0.8 nessuna proposta da banner: %+v", fc)
	}
	// Mai un'uscita che lasci passare i finding d'origine filtrati.
	for k := range out.Data {
		switch k {
		case "proposals", "assessments", "findings", "summary":
		default:
			t.Errorf("porta inattesa %q", k)
		}
	}
}

// Inventario di ssh-host-inventory su Ubuntu 22.04: versione vera, proposta
// ad alta probabilita'; una versione vecchia conferma la vulnerabilita'.
func TestInventarioUbuntu(t *testing.T) {
	s := prepara(t)
	fs := []plugincontract.Finding{
		{Asset: "web1", Kind: "cve", Key: "CVE-2024-6387", Severity: "high", Title: "x", Port: 22, Evidence: map[string]any{"cpe": "cpe:/a:openbsd:openssh:8.9p1"}},
		{Asset: "web2", Kind: "cve", Key: "CVE-2024-6387", Severity: "high", Title: "x", Port: 22, Evidence: map[string]any{"cpe": "cpe:/a:openbsd:openssh:8.9p1"}},
	}
	inv := []any{
		map[string]any{"asset": "web1", "ecosystem": "Ubuntu:22.04:LTS", "packages": []any{
			map[string]any{"name": "openssh", "version": "1:8.9p1-3ubuntu0.10", "binary": "openssh-server"}}},
		map[string]any{"asset": "web2", "ecosystem": "Ubuntu:22.04:LTS", "packages": []any{
			map[string]any{"name": "openssh", "version": "1:8.9p1-3ubuntu0.6"}}},
	}
	out := esegui(t, map[string]any{"require_packages": true}, map[string]any{"findings": plugincontract.FindingsData(fs), "packages": inv}, nil)
	ass := perKey(righe(t, out.Data["assessments"]))
	if a := ass["web1|CVE-2024-6387"]; a["verdict"] != esitoCorretto || a["likelihood"] != 0.9 || a["confidence"] != "alta" || a["version_source"] != origineInventario {
		t.Fatalf("web1: %v", a)
	}
	if a := ass["web2|CVE-2024-6387"]; a["verdict"] != esitoAffetto {
		t.Fatalf("web2: %v", a)
	}
	if fc := finding(t, out.Data["findings"]); len(fc) != 1 || fc[0].Asset != "web1" {
		t.Fatalf("fp-candidate: %+v", fc)
	}
	// Una sola richiesta a OSV per la CVE, anche con due host.
	if n := s.richieste.Load(); n != 1 {
		t.Fatalf("richieste: %d", n)
	}
	// require_packages senza inventario: niente findings.
	out = esegui(t, map[string]any{"require_packages": true}, map[string]any{"findings": plugincontract.FindingsData(fs)}, nil)
	if _, ok := out.Data["findings"]; ok {
		t.Fatal("findings emesso senza inventario con require_packages")
	}
}
