package main

import (
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestOSVDaPackageInventory(t *testing.T) {
	o := &osvFinto{
		vulns: map[string]map[string]string{
			"Debian:12/openssl@3.0.11-1~deb12u1": {"DSA-5000-1": "", "DEBIAN-CVE-2099-0001": ""},
		},
		corpi: map[string]string{"DSA-5000-1": debian},
	}
	prepara(t, o)
	// La forma esatta di Output.Data["packages"] di package-inventory.
	inventario := map[string]any{"manager": "dpkg", "packages": []map[string]any{
		{"name": "openssl", "version": "3.0.11-1~deb12u1"},
		{"name": "bash", "version": "5.2.15-2+b2"},
		{"name": "bash", "version": "5.2.15-2+b2"},
		{"name": "senzaversione", "version": ""},
	}}
	out, err := esegui(t, map[string]any{"asset": "web01", "ecosystem": "Debian:12"}, map[string]any{"packages": inventario})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(o.batch) != 1 {
		t.Fatalf("attesa una querybatch, fatte %d", len(o.batch))
	}
	if q := o.batch[0]["queries"].([]any); len(q) != 2 {
		t.Fatalf("i doppioni e le righe senza versione non vanno interrogati: %v", q)
	}
	fs := perChiave(t, out)
	dsa := fs["Debian:12/openssl/DSA-5000-1"]
	if dsa == nil || dsa["severity"] != "high" || dsa["asset"] != "web01" {
		t.Fatalf("DSA: %+v (tutti: %v)", dsa, fs)
	}
	if !strings.Contains(dsa["detail"].(string), "3.0.11-1~deb12u2") {
		t.Errorf("versione corretta mancante: %v", dsa["detail"])
	}
	ev := dsa["evidence"].(map[string]any)
	if ev["severity_source"] != "cvss_v3" || ev["cvss"] != 7.5 {
		t.Errorf("evidenza: %v", ev)
	}
	// Dettagli assenti (404): il finding resta, con gravita' medium.
	senza := fs["Debian:12/openssl/DEBIAN-CVE-2099-0001"]
	if senza == nil || senza["severity"] != "medium" {
		t.Fatalf("finding senza dettagli: %+v", senza)
	}
	sommario := out.Data["summary"].(map[string]any)
	if s := sommario["skipped"].([]string); len(s) != 1 {
		t.Errorf("saltati: %v", s)
	}
	if w := sommario["warnings"].([]string); len(w) != 1 || !strings.Contains(w[0], "404") {
		t.Errorf("avvisi: %v", w)
	}
}

func TestOSVListaConEcosistemi(t *testing.T) {
	o := &osvFinto{
		vulns: map[string]map[string]string{"npm/lodash@4.17.20": {"GHSA-xxxx-yyyy-zzzz": ""}},
		corpi: map[string]string{"GHSA-xxxx-yyyy-zzzz": ghsa},
	}
	prepara(t, o)
	out, err := esegui(t, map[string]any{}, map[string]any{"packages": []any{
		map[string]any{"name": "lodash", "version": "4.17.20", "ecosystem": "npm", "host": "app02"},
		map[string]any{"name": "requests", "version": "2.31.0"},
	}})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	fs := perChiave(t, out)
	f := fs["npm/lodash/GHSA-xxxx-yyyy-zzzz"]
	// database_specific HIGH vince sul CVSS (7.2 = high comunque, ma la fonte conta).
	if f == nil || f["severity"] != "high" || f["asset"] != "app02" {
		t.Fatalf("finding: %+v", fs)
	}
	if f["evidence"].(map[string]any)["severity_source"] != "database_specific" {
		t.Errorf("fonte: %v", f["evidence"])
	}
	if !strings.Contains(f["title"].(string), "Prototype pollution") {
		t.Errorf("titolo: %v", f["title"])
	}
	rif := f["references"].([]any)
	if len(rif) != 2 || rif[0] != "https://osv.dev/vulnerability/GHSA-xxxx-yyyy-zzzz" {
		t.Errorf("riferimenti: %v", rif)
	}
	// requests senza ecosistema viene saltato, non interrogato.
	if s := out.Data["summary"].(map[string]any)["skipped"].([]string); len(s) != 1 || !strings.Contains(s[0], "requests") {
		t.Errorf("saltati: %v", s)
	}
}

func TestOSVTettoDettagli(t *testing.T) {
	ids := map[string]string{}
	for _, id := range []string{"A-1", "A-2", "A-3", "A-4"} {
		ids[id] = ""
	}
	o := &osvFinto{vulns: map[string]map[string]string{"PyPI/x@1": ids}, corpi: map[string]string{}}
	prepara(t, o)
	out, err := esegui(t, map[string]any{"asset": "h", "max_details": 2}, map[string]any{"packages": []any{
		map[string]any{"name": "x", "version": "1", "ecosystem": "PyPI"},
	}})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(o.dettagli) != 2 {
		t.Fatalf("attese 2 letture di dettaglio, fatte %d", len(o.dettagli))
	}
	if n := len(out.Data[plugincontract.FindingsPort].([]any)); n != 4 {
		t.Fatalf("i finding oltre il tetto vanno comunque emessi: %d", n)
	}
}

func TestOSVBatchMultiple(t *testing.T) {
	o := &osvFinto{}
	prepara(t, o)
	var righe []any
	for i := 0; i < perBatch+5; i++ {
		righe = append(righe, map[string]any{"name": "p" + strings.Repeat("x", i%7) + string(rune('a'+i%26)), "version": "1." + string(rune('0'+i%10)) + "." + itoa(i), "ecosystem": "npm"})
	}
	if _, err := esegui(t, map[string]any{"asset": "h", "max_packages": 3000}, map[string]any{"packages": righe}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(o.batch) != 2 {
		t.Fatalf("attese 2 querybatch, fatte %d", len(o.batch))
	}
}
