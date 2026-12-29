package main

import (
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// TestExploitPubblico: l'evidence di exploit-intel alza la sfruttabilità
// come il KEV, con un fattore suo, e non si somma al KEV.
func TestExploitPubblico(t *testing.T) {
	p, err := leggiConfig(json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	exploit := map[string]any{"exploit_public": true, "exploit_sources": []any{"metasploit"}}
	fs := []plugincontract.Finding{
		{Asset: "h", Kind: "cve", Key: "CVE-2021-41773", Severity: "high", Title: "solo exploit", Evidence: exploit},
		{Asset: "h", Kind: "cve", Key: "CVE-2021-42013", Severity: "high", Title: "exploit e KEV",
			Evidence: map[string]any{"exploit_public": true, "kev": map[string]any{"dateAdded": "2021-11-03"}}},
		{Asset: "h", Kind: "cve", Key: "CVE-2008-3844", Severity: "high", Title: "niente"},
	}
	voci := map[string]Voce{}
	for _, v := range Valuta(p, fs) {
		voci[v.Finding.Key] = v
	}
	// 7 × 1,5 = 10,5.
	if v := voci["CVE-2021-41773"]; v.Punteggio != 10.5 || !v.Fattori.Exploit || v.Fattori.Sfruttabilita != 1.5 || !strings.Contains(v.Spiegazione, "exploit pubblico ×1.5") {
		t.Fatalf("solo exploit: %+v", v)
	}
	// Con il KEV vale solo il KEV: 7 × 2 = 14.
	if v := voci["CVE-2021-42013"]; v.Punteggio != 14 || !v.Fattori.Exploit || strings.Contains(v.Spiegazione, "exploit pubblico") {
		t.Fatalf("exploit e KEV: %+v", v)
	}
	if v := voci["CVE-2008-3844"]; v.Punteggio != 7 || v.Fattori.Exploit {
		t.Fatalf("senza exploit: %+v", v)
	}
	p, err = leggiConfig(json.RawMessage(`{"exploit_factor":3}`))
	if err != nil {
		t.Fatal(err)
	}
	if v := Valuta(p, fs[:1])[0]; v.Punteggio != 21 {
		t.Fatalf("exploit_factor: %+v", v)
	}
	if _, err := leggiConfig(json.RawMessage(`{"exploit_factor":20}`)); err == nil {
		t.Fatal("exploit_factor fuori scala accettato")
	}
}

func TestEPSSPercentuale(t *testing.T) {
	if e, ok := epssDi(map[string]any{"epss": "42"}); !ok || e != 0.42 {
		t.Fatal(e)
	}
	if e, ok := epssDi(map[string]any{"epss": map[string]any{"score": 0.1}}); !ok || e != 0.1 {
		t.Fatal(e)
	}
	if _, ok := epssDi(map[string]any{"epss": 300.0}); ok {
		t.Fatal("epss fuori scala accettato")
	}
}

// TestSoglieDefaultTarate: con i default un finding high da solo dà un asset
// medium, un critical da solo high, un high nel KEV high.
func TestSoglieDefaultTarate(t *testing.T) {
	gravita := func(f plugincontract.Finding) any {
		t.Helper()
		out := esegui(t, `{}`, []plugincontract.Finding{f})
		return out.Data["findings"].([]any)[0].(map[string]any)["severity"]
	}
	base := plugincontract.Finding{Asset: "h", Kind: "http-exposure", Key: "/.env", Title: "t"}
	casi := []struct {
		sev  plugincontract.Severity
		kev  bool
		want string
	}{
		{"high", false, "medium"},
		{"critical", false, "high"},
		{"high", true, "high"},
		{"medium", false, "medium"},
	}
	for _, c := range casi {
		f := base
		f.Severity = c.sev
		if c.kev {
			f.Kind, f.Key = "cve", "CVE-2024-1"
			f.Evidence = map[string]any{"kev": map[string]any{"date_added": "2024-01-01"}}
		}
		if got := gravita(f); got != c.want {
			t.Errorf("%s kev=%v: asset %v, atteso %s", c.sev, c.kev, got, c.want)
		}
	}
}
