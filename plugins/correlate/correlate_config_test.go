package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/findings"
)

func TestRegolaUtenteEDisable(t *testing.T) {
	cfg := `{
  "disable": ["service-stack", "cve-spread"],
  "rules": [{
    "name": "epss-alto",
    "title": "CVE con EPSS alto",
    "scope": "asset",
    "all": [{"kind": "cve", "evidence": {"epss": {"gte": 0.5}, "vendor": {"glob": "open*"}}}],
    "severity": "critical"
  }]
}`
	fs := []plugincontract.Finding{
		f("h1", "cve", "CVE-1", "medium", 0, map[string]any{"epss": 0.7, "vendor": "OpenBSD"}),
		f("h2", "cve", "CVE-2", "medium", 0, map[string]any{"epss": 0.1, "vendor": "OpenBSD"}),
		f("h3", "cve", "CVE-3", "medium", 0, map[string]any{"epss": "0.9", "vendor": "acme"}),
	}
	got := perKey(esegui(t, cfg, fs))
	if len(got) != 1 || got["epss-alto/h1"]["severity"] != "critical" {
		t.Fatalf("regola utente: %v", got)
	}
}

func TestNone(t *testing.T) {
	cfg := `{"disable":["service-stack","cve-spread","kev-exposed","admin-exposed-vulnerable"],"rules":[{"name":"senza-tls","title":"x","scope":"asset",
	  "all":[{"kind":"open-port","key":"tcp/80"}],"none":[{"kind":"open-port","key":"tcp/443"}]}]}`
	got := perKey(esegui(t, cfg, []plugincontract.Finding{
		f("a", "open-port", "tcp/80", "info", 80, nil),
		f("b", "open-port", "tcp/80", "info", 80, nil), f("b", "open-port", "tcp/443", "info", 443, nil),
	}))
	if len(got) != 1 || got["senza-tls/a"] == nil {
		t.Fatalf("none: %v", got)
	}
}

func TestConfigRifiutate(t *testing.T) {
	for _, cfg := range []string{
		`{"rules":[{"name":"X Y","title":"t","scope":"asset","all":[{"kind":"a"}]}]}`,
		`{"rules":[{"name":"a","title":"t","scope":"rete","all":[{"kind":"a"}]}]}`,
		`{"rules":[{"name":"a","title":"t","scope":"asset"}]}`,
		`{"rules":[{"name":"a","title":"t","scope":"asset","all":[{"evidence":{"x":{"regex":"."}}}]}]}`,
		`{"rules":[{"name":"a","title":"t","scope":"asset","all":[{"evidence":{"x":{"gt":"tanto"}}}]}]}`,
		`{"rules":[{"name":"a","title":"t","scope":"asset","all":[{"kind":"a","code":"rm -rf"}]}]}`,
		`{"disable":["inesistente"]}`,
		`{"rules":[{"name":"a","title":"t","scope":"asset","all":[{"kind":"a"}],"raise":9}]}`,
	} {
		if _, _, err := leggiConfig(json.RawMessage(cfg)); err == nil {
			t.Errorf("config accettata: %s", cfg)
		}
	}
}

func TestProprietaEIngressi(t *testing.T) {
	out := esegui(t, `{}`, fixture())
	monte := plugincontract.Output{Data: map[string]any{"findings": plugincontract.FindingsData(fixture())}}
	c := findings.Collect([]plugincontract.Output{monte, out})
	// Nessun finding a monte riemesso: zero doppioni, i membri restano del nodo a monte.
	if c.Duplicates != 0 {
		t.Fatalf("finding a monte riemessi: %d doppioni", c.Duplicates)
	}
	for i, x := range c.Findings {
		if x.Kind == "correlation" && i < len(fixture()) {
			t.Fatal("ordine inatteso")
		}
	}
	// Un ingresso su due: niente uscita findings.
	out2, err := correlate{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"expected_inputs":2}`), Data: map[string]any{"findings_b": plugincontract.FindingsData(fixture())},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out2.Data["findings"]; ok || !strings.Contains(out2.Data["warning"].(string), "1 ingressi su 2") {
		t.Fatalf("expected_inputs non rispettato: %v", out2.Data["warning"])
	}
}
