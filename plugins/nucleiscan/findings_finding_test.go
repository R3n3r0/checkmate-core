package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

func bersaglioTest(t *testing.T) bersaglio {
	t.Helper()
	b, err := Bersaglio("https://app.example.com")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func perChiave(fs []plugincontract.Finding) map[string]plugincontract.Finding {
	m := map[string]plugincontract.Finding{}
	for _, f := range fs {
		m[f.Kind+" "+f.Key] = f
	}
	return m
}

func TestFindingDalFixture(t *testing.T) {
	r, err := Interpreta(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	fs, righe, cves := Finding(bersaglioTest(t), r.Risultati, true, false)
	m := perChiave(fs)

	// Due risultati dello stesso template e matcher sono un finding solo.
	lfi, ok := m["web-vuln CVE-2021-41773/lfi"]
	if !ok {
		t.Fatalf("finding web-vuln del template CVE mancante: %v", m)
	}
	if lfi.Asset != "https://app.example.com" || lfi.Severity != plugincontract.SeverityHigh || lfi.Port != 443 {
		t.Errorf("lfi = %+v", lfi)
	}
	matched := lfi.Evidence["matched_at"].([]string)
	if len(matched) != 2 {
		t.Fatalf("matched_at = %v", matched)
	}
	for _, u := range matched {
		if strings.ContainsAny(u, "?#@") {
			t.Errorf("matched_at con credenziali, query o frammento: %q", u)
		}
	}
	if fmt.Sprint(lfi.Evidence["cve"]) != "[CVE-2021-41773]" || fmt.Sprint(lfi.Evidence["cwe"]) != "[CWE-22]" || lfi.Evidence["cvss"] != 7.5 {
		t.Errorf("classificazione: %v", lfi.Evidence)
	}
	if lfi.References[0] != "https://nvd.nist.gov/vuln/detail/CVE-2021-41773" {
		t.Errorf("riferimenti: %v", lfi.References)
	}
	if !strings.Contains(lfi.Detail, "Rimedio: Update to Apache") {
		t.Errorf("dettaglio senza rimedio: %q", lfi.Detail)
	}

	// Senza matcher la Key e' solo l'id del template.
	git, ok := m["web-vuln git-config"]
	if !ok || git.Severity != plugincontract.SeverityMedium {
		t.Fatalf("git-config = %+v", git)
	}
	if _, ok := git.Evidence["extracted"]; ok {
		t.Error("i valori estratti non vanno in evidence per default")
	}
	// Con l'estrattore la Key usa il suo nome; unknown vale info.
	strano := m["web-vuln strano/versione"]
	if strano.Severity != plugincontract.SeverityInfo || strano.Evidence["template_severity"] != "unknown" {
		t.Errorf("strano = %+v", strano)
	}
	if fmt.Sprint(strano.Evidence["matched_at"]) != "[app.example.com:8443]" || strano.Port != 8443 {
		t.Errorf("matched_at di rete: %v porta %d", strano.Evidence["matched_at"], strano.Port)
	}

	// Il finding cve ha la forma di cve-lookup: asset = host, key = la CVE,
	// e enrich.CVEDi (kev-check, epss-score) lo riconosce.
	cve, ok := m["cve CVE-2021-41773"]
	if !ok {
		t.Fatalf("finding cve mancante: %v", m)
	}
	if cve.Asset != "app.example.com" || cve.Severity != plugincontract.SeverityHigh || cve.Port != 443 || cve.Protocol != "tcp" {
		t.Errorf("cve = %+v", cve)
	}
	if id, ok := enrich.CVEDi(cve); !ok || id != "CVE-2021-41773" {
		t.Errorf("CVEDi = %q %v", id, ok)
	}
	if cve.Evidence["cvss"] != 7.5 || fmt.Sprint(cve.Evidence["cwe"]) != "[CWE-22]" {
		t.Errorf("evidence cve: %v", cve.Evidence)
	}
	if _, ok := m["cve CVE-2099-0001"]; !ok {
		t.Error("CVE da stringa separata da virgole non letta")
	}
	if fmt.Sprint(cves) != "[CVE-2021-41773 CVE-2099-0001]" {
		t.Errorf("cves = %v", cves)
	}
	if len(fs) != 6 {
		t.Errorf("finding = %d, attesi 4 web-vuln e 2 cve", len(fs))
	}
	for _, f := range fs {
		if !f.Normalize() {
			t.Errorf("finding non valido: %+v", f)
		}
	}

	// La tabella mette prima i piu' gravi.
	if len(righe) != 4 || righe[0]["severity"] != "high" || righe[len(righe)-1]["severity"] != "info" {
		t.Errorf("righe = %v", righe)
	}

	// Nessuna credenziale, query o segreto estratto finisce nei finding.
	b, _ := json.Marshal(plugincontract.FindingsData(fs))
	for _, segreto := range []string{"secret", "token=abc", "ghp_SEGRETO", "user:"} {
		if strings.Contains(string(b), segreto) {
			t.Errorf("%q nei finding: %s", segreto, b)
		}
	}
}

func TestFindingOpzioni(t *testing.T) {
	r, _ := Interpreta(fixture(t))
	fs, _, cves := Finding(bersaglioTest(t), r.Risultati, false, true)
	for _, f := range fs {
		if f.Kind != "web-vuln" {
			t.Errorf("con cve_findings spento: %s %s", f.Kind, f.Key)
		}
	}
	// L'elenco delle CVE c'e' anche senza finding cve.
	if len(cves) != 2 {
		t.Errorf("cves = %v", cves)
	}
	git := perChiave(fs)["web-vuln git-config"]
	if fmt.Sprint(git.Evidence["extracted"]) != "[url = https://ghp_SEGRETO@github.com/acme/app.git]" {
		t.Errorf("extracted = %v", git.Evidence["extracted"])
	}
}
