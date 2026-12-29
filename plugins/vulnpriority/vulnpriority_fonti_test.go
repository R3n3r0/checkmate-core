package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestFonteGiuVaSuUnchecked(t *testing.T) {
	s := prepara(t)
	s.statusADP.Store(500)
	out := esegui(t, map[string]any{}, map[string]any{"findings": plugincontract.FindingsData(ingresso)}, nil)
	if _, ok := out.Data["findings"]; ok {
		t.Fatal("findings emesso con Vulnrichment giu'")
	}
	if fs := finding(t, out.Data["unchecked"]); len(fs) != len(ingresso) {
		t.Errorf("unchecked: %d", len(fs))
	}
	s.statusADP.Store(0)
	s.statusKEV.Store(503)
	out = esegui(t, map[string]any{}, map[string]any{"findings": plugincontract.FindingsData(ingresso)}, nil)
	if _, ok := out.Data["findings"]; ok {
		t.Fatal("findings emesso con il KEV giu'")
	}
	// Senza KEV si decide con il solo ADP.
	out = esegui(t, map[string]any{"use_cisa_kev": false}, map[string]any{"findings": plugincontract.FindingsData(ingresso)}, nil)
	if _, ok := out.Data["findings"]; !ok {
		t.Fatal("findings mancante con use_cisa_kev=false")
	}
}

func TestSenzaCVEFindingVuoto(t *testing.T) {
	s := prepara(t)
	in := []plugincontract.Finding{{Asset: "10.0.0.5", Kind: "open-port", Key: "tcp/22", Title: "x"}}
	out := esegui(t, map[string]any{}, map[string]any{"findings": plugincontract.FindingsData(in)}, nil)
	fs, ok := out.Data["findings"].([]any)
	if !ok || len(fs) != 0 {
		t.Fatalf("attesa lista vuota: %v", out.Data["findings"])
	}
	if s.richieste.Load() != 0 {
		t.Error("fonti contattate senza CVE")
	}
}

func TestIngressiAttesiEOltre(t *testing.T) {
	prepara(t)
	out := esegui(t, map[string]any{"expected_inputs": 2}, map[string]any{"findings": plugincontract.FindingsData(ingresso)}, nil)
	if _, ok := out.Data["findings"]; ok {
		t.Error("findings con un ingresso su due")
	}
	out = esegui(t, map[string]any{"max_cves": 2}, map[string]any{"findings": plugincontract.FindingsData(ingresso)}, nil)
	if _, ok := out.Data["findings"]; ok {
		t.Error("findings oltre max_cves")
	}
	if _, ok := out.Data["unchecked"]; !ok {
		t.Error("unchecked mancante oltre max_cves")
	}
}

func TestVulnCheck(t *testing.T) {
	s := prepara(t)
	t.Setenv("VULNCHECK_TOKEN", tokenFinto)
	in := []plugincontract.Finding{{Asset: "10.0.0.7", Kind: "cve", Key: "CVE-2022-1388", Severity: "high", Title: "F5"}}
	out := esegui(t, map[string]any{"vulncheck_token_env": "VULNCHECK_TOKEN", "mission_impact": "high"},
		map[string]any{"findings": plugincontract.FindingsData(in)}, nil)
	fs := finding(t, out.Data["findings"])
	// ADP none, ma in VulnCheck KEV -> active/yes/total/high = Act.
	if len(fs) != 1 || fs[0].Evidence["decision"] != decAct || fs[0].Evidence["vulncheck_kev"] != true || fs[0].Evidence["ransomware"] != true {
		t.Fatalf("%+v", fs)
	}
	if fs[0].Evidence["attribution"] != AttribuzioneVulnCheck || !strings.Contains(fs[0].Detail, "VulnCheck KEV") {
		t.Errorf("attribuzione mancante: %v / %s", fs[0].Evidence, fs[0].Detail)
	}
	if out.Data["summary"].(map[string]any)["attribution"] != AttribuzioneVulnCheck {
		t.Error("attribuzione mancante nel summary")
	}
	if a, _ := s.authZip.Load().(string); a != "" {
		t.Errorf("token mandato alla URL firmata: %q", a)
	}
	// Il token non compare in nessuna uscita.
	b, _ := json.Marshal(out.Data)
	if strings.Contains(string(b), tokenFinto) || strings.Contains(string(b), "firma-segreta") {
		t.Error("segreto nell'uscita")
	}

	// sha256 diverso: il backup si rifiuta.
	muCataloghi.Lock()
	cataloghi = map[string]*catalogoKEV{}
	muCataloghi.Unlock()
	s.sha = strings.Repeat("0", 64)
	out = esegui(t, map[string]any{"vulncheck_token_env": "VULNCHECK_TOKEN"}, map[string]any{"findings": plugincontract.FindingsData(in)}, nil)
	if _, ok := out.Data["findings"]; ok {
		t.Error("findings con un backup alterato")
	}

	// Token sbagliato: errore senza il valore.
	muCataloghi.Lock()
	cataloghi = map[string]*catalogoKEV{}
	muCataloghi.Unlock()
	t.Setenv("VULNCHECK_TOKEN", "altro-token-sbagliato")
	out = esegui(t, map[string]any{"vulncheck_token_env": "VULNCHECK_TOKEN"}, map[string]any{"findings": plugincontract.FindingsData(in)}, nil)
	b, _ = json.Marshal(out.Data)
	if strings.Contains(string(b), "altro-token-sbagliato") || !strings.Contains(string(b), "401") {
		t.Errorf("errore del token: %s", b)
	}
}

func TestTokenMancante(t *testing.T) {
	prepara(t)
	t.Setenv("VULNCHECK_VUOTA", "")
	b, _ := json.Marshal(map[string]any{"vulncheck_token_env": "VULNCHECK_VUOTA"})
	_, err := vulnpriority{}.Execute(context.Background(), plugincontract.Input{Config: b, Data: map[string]any{"findings": plugincontract.FindingsData(ingresso)}})
	if err == nil {
		t.Fatal("variabile vuota accettata")
	}
}
