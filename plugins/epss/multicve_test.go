package main

import (
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// Con piu' CVE in evidence.cves conta la piu' probabile da sfruttare.
func TestArricchisciEvidenceCVEs(t *testing.T) {
	punteggi := map[string]Punteggio{
		"CVE-2017-0144": {EPSS: 0.94, Percentile: 0.99, Data: "2026-11-26"},
		"CVE-2017-0143": {EPSS: 0.20, Percentile: 0.90, Data: "2026-11-26"},
	}
	fs := []plugincontract.Finding{
		{Asset: "192.0.2.10", Kind: "scanner-vuln", Key: "nessus/97833", Severity: "medium", Title: "MS17-010",
			Evidence: map[string]any{"cves": []any{"CVE-2017-0143", "CVE-2017-0144"}}},
		{Asset: "192.0.2.11", Kind: "scanner-vuln", Key: "nessus/1", Severity: "low", Title: "x",
			Evidence: map[string]any{"cves": []any{"CVE-2099-0001"}}},
	}
	o := opzioni{soglia: 0.5, sev: plugincontract.SeverityHigh, maxCVE: 100}
	tutti, toccati, righe := Arricchisci(fs, punteggi, o)
	if len(tutti) != 2 || len(toccati) != 1 || len(righe) != 2 {
		t.Fatalf("tutti %d, toccati %d, righe %d", len(tutti), len(toccati), len(righe))
	}
	f := toccati[0]
	ev := f.Evidence["epss"].(map[string]any)
	if f.Severity != plugincontract.SeverityHigh || ev["cve"] != "CVE-2017-0144" || ev["epss"] != 0.94 {
		t.Fatalf("%s %v", f.Severity, ev)
	}
	for _, r := range righe {
		if r["assets"] != "192.0.2.10" {
			t.Errorf("riga %v", r)
		}
	}
}
