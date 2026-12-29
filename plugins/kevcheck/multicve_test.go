package main

import (
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// I finding con piu' CVE in evidence.cves (scanner-vuln, vendor-advisory,
// ssvc) entrano nel KEV se una qualunque delle loro CVE c'e'.
func TestArricchisciEvidenceCVEs(t *testing.T) {
	cat := &catalogo{Versione: "2026.11.26", Voci: map[string]voceKEV{
		"CVE-2017-0144": {CVE: "CVE-2017-0144", Ransomware: "Unknown", Vendor: "Microsoft"},
		"CVE-2017-0145": {CVE: "CVE-2017-0145", Ransomware: "Known", Vendor: "Microsoft"},
	}}
	fs := []plugincontract.Finding{
		{Asset: "192.0.2.10", Kind: "scanner-vuln", Key: "nessus/97833", Severity: "high", Title: "MS17-010",
			Evidence: map[string]any{"cves": []any{"CVE-2017-0143", "CVE-2017-0144", "CVE-2017-0145"}}},
		{Asset: "192.0.2.10", Kind: "vendor-advisory", Key: "cisco/cisco-sa-1", Severity: "medium", Title: "advisory",
			Evidence: map[string]any{"cves": []any{"CVE-2024-0001"}}},
		{Asset: "192.0.2.11", Kind: "ssvc", Key: "CVE-2017-0144", Severity: "medium", Title: "ssvc"},
	}
	tutti, toccati, righe := Arricchisci(fs, cat, plugincontract.SeverityCritical)
	if len(tutti) != 3 || len(toccati) != 2 || len(righe) != 2 {
		t.Fatalf("tutti %d, toccati %d, righe %d", len(tutti), len(toccati), len(righe))
	}
	for _, f := range toccati {
		ev := f.Evidence["kev"].(map[string]any)
		if f.Severity != plugincontract.SeverityCritical {
			t.Errorf("%s: gravita' %s", f.Key, f.Severity)
		}
		switch f.Kind {
		case "scanner-vuln":
			// Preferita la CVE usata in campagne ransomware.
			if ev["cveID"] != "CVE-2017-0145" || ev["knownRansomwareCampaignUse"] != "Known" || len(ev["cves"].([]string)) != 2 {
				t.Errorf("scanner-vuln: %v", ev)
			}
		case "ssvc":
			if _, ok := ev["cveID"]; ok {
				t.Errorf("una CVE sola: niente cveID, %v", ev)
			}
		}
	}
	for _, f := range tutti {
		if f.Kind == "vendor-advisory" && f.Severity != "medium" {
			t.Errorf("advisory fuori dal KEV toccato: %+v", f)
		}
	}
}
