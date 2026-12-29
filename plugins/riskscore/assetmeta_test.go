package main

import (
	"context"
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// TestCriticitaDallaPaginaAsset: senza un pattern in config la criticità
// viene da Input.AssetMeta; un pattern esplicito vince, use_asset_meta false
// la ignora.
func TestCriticitaDallaPaginaAsset(t *testing.T) {
	fs := []plugincontract.Finding{
		{Asset: "10.0.0.5", Kind: "cve", Key: "CVE-2024-6387", Severity: "high", Title: "regreSSHion"},
		{Asset: "https://web.example.com/login", Kind: "http-header", Key: "csp", Severity: "medium", Title: "CSP"},
	}
	meta := map[string]plugincontract.AssetMeta{
		"10.0.0.5":        {Owner: "team-infra", Criticality: "critical"},
		"web.example.com": {Owner: "team-web", Criticality: "low"},
	}
	run := func(cfg string) (map[string]Voce, []any) {
		out, err := riskScore{}.Execute(context.Background(), plugincontract.Input{
			Config: json.RawMessage(cfg), AssetMeta: meta,
			Data: map[string]any{"findings": plugincontract.FindingsData(fs)},
		})
		if err != nil {
			t.Fatal(err)
		}
		voci := map[string]Voce{}
		for _, r := range out.Data["prioritized"].([]any) {
			m := r.(map[string]any)
			voci[m["key"].(string)] = Voce{Punteggio: m["score"].(float64), Fattori: m["factors"].(Fattori)}
		}
		return voci, out.Data["assets"].([]any)
	}
	v, assets := run(`{}`)
	if c := v["CVE-2024-6387"]; c.Punteggio != 21 || c.Fattori.RegolaCrit != "asset_meta:critical" {
		t.Fatalf("critical dalla pagina Asset: %+v", c)
	}
	if c := v["csp"]; c.Punteggio != 2 || c.Fattori.RegolaCrit != "asset_meta:low" {
		t.Fatalf("low dalla pagina Asset (asset URL): %+v", c)
	}
	if a := assets[0].(map[string]any); a["asset"] != "10.0.0.5" || a["owner"] != "team-infra" || a["criticality"] != 3.0 {
		t.Fatalf("riga d'asset: %v", a)
	}

	v, _ = run(`{"asset_criticality":{"10.0.0.5":2},"asset_meta_weights":{"low":0}}`)
	if c := v["CVE-2024-6387"]; c.Punteggio != 14 || c.Fattori.RegolaCrit != "10.0.0.5" {
		t.Fatalf("il pattern in config deve vincere: %+v", c)
	}
	if c := v["csp"]; c.Punteggio != 0 {
		t.Fatalf("peso low 0: %+v", c)
	}
	v, _ = run(`{"use_asset_meta":false}`)
	if c := v["CVE-2024-6387"]; c.Punteggio != 7 || c.Fattori.RegolaCrit != "" {
		t.Fatalf("use_asset_meta false: %+v", c)
	}

	for _, cfg := range []string{`{"asset_meta_weights":{"urgent":2}}`, `{"asset_meta_weights":{"high":101}}`, `{"asset_meta_weights":{"low":-1}}`} {
		if _, err := leggiConfig(json.RawMessage(cfg)); err == nil {
			t.Errorf("%s accettata", cfg)
		}
	}
	if !(riskScore{}).Manifest().WantsContext(plugincontract.ContextAssetMeta) {
		t.Fatal("il manifest deve chiedere asset_meta")
	}
}

// TestSenzaMetadati: senza Input.AssetMeta (un host vecchio, o
// POST /api/plugins/execute) il punteggio è quello di prima.
func TestSenzaMetadati(t *testing.T) {
	p, err := leggiConfig(nil)
	if err != nil {
		t.Fatal(err)
	}
	if c, r := criticitaDi(p, "10.0.0.5"); c != 1 || r != "" {
		t.Fatalf("criticità %v %q", c, r)
	}
}
