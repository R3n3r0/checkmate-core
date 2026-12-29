package main

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/findings"
)

func fixture() []plugincontract.Finding {
	return []plugincontract.Finding{
		{Asset: "10.0.0.5", Kind: "open-port", Key: "tcp/22", Title: "SSH", Port: 22, Protocol: "tcp"},
		{Asset: "10.0.0.5", Kind: "cve", Key: "CVE-2024-6387", Severity: "high", Title: "regreSSHion", Port: 22,
			Evidence: map[string]any{"kev": true, "epss": 0.5}},
		{Asset: "10.0.0.5", Kind: "cve", Key: "CVE-2023-0001", Severity: "medium", Title: "altro", Port: 8080},
		{Asset: "https://web.example.com", Kind: "http-header", Key: "strict-transport-security", Severity: "medium", Title: "HSTS"},
		{Asset: "web.example.com", Kind: "internet-exposure", Key: "public-ip", Severity: "info", Title: "IP pubblico"},
	}
}

func esegui(t *testing.T, cfg string, fs ...[]plugincontract.Finding) plugincontract.Output {
	t.Helper()
	data := map[string]any{}
	for i, l := range fs {
		data[[]string{"findings", "findings_b", "findings_c"}[i]] = plugincontract.FindingsData(l)
	}
	out, err := riskScore{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(cfg), Data: data})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestFormula(t *testing.T) {
	p, err := leggiConfig(json.RawMessage(`{"asset_criticality":{"10.0.0.*":2,"10.0.0.5":3}}`))
	if err != nil {
		t.Fatal(err)
	}
	voci := Valuta(p, fixture())
	// CVE con KEV ed EPSS sulla porta 22 aperta, asset con criticità 3 (il
	// pattern esatto batte il glob): 7 × (2 × 1,5) × 1,5 × 3 = 94,5.
	if v := voci[0]; v.Finding.Key != "CVE-2024-6387" || v.Punteggio != 94.5 {
		t.Fatalf("prima voce inattesa: %+v", v)
	}
	if v := voci[0]; v.Fattori.RegolaCrit != "10.0.0.5" || !v.Fattori.KEV || v.Fattori.Sfruttabilita != 3 {
		t.Fatalf("fattori inattesi: %+v", v.Fattori)
	}
	if !strings.Contains(voci[0].Spiegazione, "KEV ×2") || !strings.Contains(voci[0].Spiegazione, "= 94.5") {
		t.Fatalf("spiegazione: %s", voci[0].Spiegazione)
	}
	// HSTS su un asset esposto su Internet (internet-exposure sull'host): 4 × 2.
	var hsts Voce
	for _, v := range voci {
		if v.Finding.Kind == "http-header" {
			hsts = v
		}
	}
	if hsts.Punteggio != 8 || hsts.Fattori.MotivoEsp != "esposto su Internet" {
		t.Fatalf("hsts: %+v", hsts)
	}
	// La CVE su 8080 senza porta aperta: 4 × 1 × 1 × 3 = 12.
	for _, v := range voci {
		if v.Finding.Key == "CVE-2023-0001" && v.Punteggio != 12 {
			t.Fatalf("cve senza esposizione: %+v", v)
		}
	}
	assets := PerAsset(p, voci)
	// 94,5 + 0,1 × (12 + 0) = 95,7 → critical.
	if assets[0].Host != "10.0.0.5" || assets[0].Punteggio != 95.7 || assets[0].Gravita != "critical" {
		t.Fatalf("asset: %+v", assets[0])
	}
}

func TestDeterminismo(t *testing.T) {
	a := esegui(t, `{}`, fixture())
	fs := fixture()
	for i, j := 0, len(fs)-1; i < j; i, j = i+1, j-1 {
		fs[i], fs[j] = fs[j], fs[i]
	}
	b := esegui(t, `{}`, fs)
	if !reflect.DeepEqual(a.Data["prioritized"], b.Data["prioritized"]) || !reflect.DeepEqual(a.Data["findings"], b.Data["findings"]) {
		t.Fatal("l'ordine d'ingresso cambia l'uscita")
	}
}

func TestFindingRiskEProprieta(t *testing.T) {
	out := esegui(t, `{}`, fixture())
	lista := out.Data["findings"].([]any)
	if len(lista) != 2 {
		t.Fatalf("atteso un finding per asset, ottenuti %d", len(lista))
	}
	for _, el := range lista {
		m := el.(map[string]any)
		if m["kind"] != "risk" || m["key"] != "asset-score" {
			t.Fatalf("finding inatteso: %v", m)
		}
		// Il punteggio sta nelle evidenze, non nel titolo.
		score := m["evidence"].(map[string]any)["score"].(float64)
		if strings.Contains(m["title"].(string), num(score)) {
			t.Fatalf("il punteggio non deve stare nel titolo: %v", m["title"])
		}
	}
	// Semantica dell'host: il nodo a monte e risk-score insieme. I finding a
	// monte restano del nodo a monte (risk-score non li riemette).
	monte := plugincontract.Output{Data: map[string]any{"findings": plugincontract.FindingsData(fixture())}}
	c := findings.Collect([]plugincontract.Output{monte, out})
	if len(c.Findings) != len(fixture())+2 || c.Duplicates != 0 {
		t.Fatalf("collect: %d finding, %d doppioni", len(c.Findings), c.Duplicates)
	}
}

func TestIngressiAttesi(t *testing.T) {
	out := esegui(t, `{"expected_inputs":2}`, fixture())
	if _, ok := out.Data["findings"]; ok {
		t.Fatal("con un ingresso su due il nodo non deve emettere findings")
	}
	if out.Data["prioritized"] == nil {
		t.Fatal("prioritized deve esserci comunque")
	}
	out = esegui(t, `{"expected_inputs":2}`, fixture(), nil)
	if _, ok := out.Data["findings"]; !ok {
		t.Fatal("con due ingressi (anche vuoti) il nodo emette findings")
	}
}

func TestSoglieEConfig(t *testing.T) {
	for _, cfg := range []string{
		`{"thresholds":{"low":50,"high":10}}`,
		`{"kev_factor":0.5}`,
		`{"severity_weights":{"urgent":3}}`,
		`{"asset_criticality":{"x":1000}}`,
		`{"sconosciuto":1}`,
	} {
		if _, err := leggiConfig(json.RawMessage(cfg)); err == nil {
			t.Errorf("config %s accettata", cfg)
		}
	}
	p, _ := leggiConfig(json.RawMessage(`{"thresholds":{"critical":200}}`))
	if livello(p, 95.7) != "high" || livello(p, 0.5) != "info" {
		t.Fatal("soglie non applicate")
	}
}
