package findings

import (
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// TestCollect verifica lo scarto degli elementi non validi, la
// deduplicazione per fingerprint e i formati accettati.
func TestCollect(t *testing.T) {
	outs := []plugincontract.Output{
		{Data: map[string]any{"findings": []any{
			map[string]any{"asset": " 10.0.0.1 ", "kind": "cve", "key": "CVE-1", "title": "uno", "severity": "low"},
			map[string]any{"asset": "10.0.0.1", "kind": "cve", "key": "CVE-1", "title": "uno", "severity": "critical"}, // duplicato più grave
			map[string]any{"asset": "", "kind": "cve", "key": "CVE-2", "title": "senza asset"},
			map[string]any{"asset": "h", "kind": "cve", "key": "CVE-3", "title": "t", "severity": "bogus"},
			"non un oggetto",
			map[string]any{"asset": "h", "kind": "cve", "key": "CVE-4", "title": "t", "port": "non un numero"},
		}}},
		// Slice tipizzata, come da un plugin .so.
		{Data: map[string]any{"findings": []plugincontract.Finding{finding("H", "tcp/1", "", "t")}}},
		{Data: map[string]any{"findings": "non una lista"}},
		{Data: map[string]any{"altro": 1}},
	}
	c := Collect(outs)
	if len(c.Findings) != 2 {
		t.Fatalf("finding %d, attesi 2: %+v", len(c.Findings), c.Findings)
	}
	if c.Findings[0].Severity != plugincontract.SeverityCritical || c.Findings[0].Asset != "10.0.0.1" {
		t.Errorf("il duplicato più grave deve vincere: %+v", c.Findings[0])
	}
	if c.Findings[1].Severity != plugincontract.SeverityInfo {
		t.Errorf("gravità vuota deve valere info: %+v", c.Findings[1])
	}
	if c.Skipped != 5 || c.Duplicates != 1 {
		t.Errorf("scartati %d (attesi 5), duplicati %d (atteso 1)", c.Skipped, c.Duplicates)
	}
}

// TestDuplicatiUnisconoLeEvidenze: a parità di gravità vince la prima
// versione, ma le evidenze aggiunte da un arricchitore non vanno perse.
func TestDuplicatiUnisconoLeEvidenze(t *testing.T) {
	a := plugincontract.Finding{Asset: "h", Kind: "cve", Key: "CVE-2024-1", Severity: "critical", Title: "t",
		Evidence: map[string]any{"cvss": 9.8}, References: []string{"https://nvd"}}
	b := a
	b.Evidence = map[string]any{"kev": map[string]any{"due_date": "2025-01-01"}, "cvss": 1.0}
	b.References = []string{"https://nvd", "https://cisa"}
	c := Collect([]plugincontract.Output{out(a), out(b)})
	if len(c.Findings) != 1 {
		t.Fatalf("finding %d, atteso 1", len(c.Findings))
	}
	ev := c.Findings[0].Evidence
	if ev["kev"] == nil || ev["cvss"] != 9.8 {
		t.Errorf("evidenze unite male: %v", ev)
	}
	if len(c.Findings[0].References) != 2 {
		t.Errorf("riferimenti: %v", c.Findings[0].References)
	}
}
