package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func run(t *testing.T, cfg map[string]any, data map[string]any) (plugincontract.Output, error) {
	t.Helper()
	var raw json.RawMessage
	if cfg != nil {
		b, _ := json.Marshal(cfg)
		raw = b
	}
	return mdreport{}.Execute(context.Background(), plugincontract.Input{Config: raw, Data: data})
}

func viaWire(t *testing.T, out plugincontract.Output) plugincontract.Output {
	t.Helper()
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var back plugincontract.Output
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	return back
}

func campione() []any {
	return []any{
		map[string]any{"asset": "10.0.0.1", "kind": "open-port", "key": "tcp/23", "severity": "high", "title": "Telnet aperto", "port": 23, "protocol": "tcp"},
		map[string]any{"asset": "10.0.0.1", "kind": "open-port", "key": "tcp/22", "severity": "info", "title": "SSH aperto", "port": 22, "protocol": "tcp"},
		map[string]any{"asset": "web.example.com", "kind": "cve", "key": "CVE-2024-6387", "severity": "critical", "title": "OpenSSH vulnerabile", "detail": "regreSSHion"},
		map[string]any{"asset": "web.example.com", "kind": "http-header", "key": "hsts", "severity": "medium", "title": "HSTS mancante"},
	}
}

func TestManifest(t *testing.T) {
	m := mdreport{}.Manifest()
	if m.APIVersion != plugincontract.APIVersion || m.Name != "markdown-report" {
		t.Fatal(m)
	}
	var s map[string]any
	if err := json.Unmarshal(m.ConfigSchema, &s); err != nil {
		t.Fatal(err)
	}
	for _, p := range m.Outputs {
		if p.Name == plugincontract.FindingsPort {
			t.Fatal("un nodo di report non deve emettere findings")
		}
	}
}

func TestReportMarkdown(t *testing.T) {
	out, err := run(t, map[string]any{"include_detail": true}, map[string]any{"findings": campione()})
	if err != nil {
		t.Fatal(err)
	}
	out = viaWire(t, out)
	r := out.Data["report"].(string)
	for _, atteso := range []string{
		"# Report dei finding", "4 finding su 2 asset", "| CRITICAL | 1 |", "| **Totale** | **4** |",
		"## I 4 più gravi", "### web\\.example\\.com (1 critical, 1 medium)", "regreSSHion",
		"- **HIGH** Telnet aperto (open\\-port: tcp/23, porta tcp/23)",
	} {
		if !strings.Contains(r, atteso) {
			t.Errorf("manca %q in:\n%s", atteso, r)
		}
	}
	// Gli asset per gravita' massima: web (critical) prima di 10.0.0.1 (high).
	if strings.Index(r, "### web") > strings.Index(r, "### 10") {
		t.Error("ordine degli asset sbagliato")
	}
	var render map[string]string
	json.Unmarshal(out.Render, &render)
	if render["text"] != r {
		t.Error("render diverso dal report")
	}
	s := out.Data["summary"].(map[string]any)
	if s["total"].(float64) != 4 || s["assets"].(float64) != 2 {
		t.Fatalf("summary: %v", s)
	}
}

func TestReportEscapeCampiOstili(t *testing.T) {
	ostile := []any{map[string]any{
		"asset": "evil|host", "kind": "k", "key": "x", "severity": "high",
		"title": "![img](http://attacker/p.png) [clicca](javascript:alert(1)) <img src=x onerror=alert(1)>\n# Titolo finto\n| a | b |",
	}}
	out, err := run(t, nil, map[string]any{"findings": ostile})
	if err != nil {
		t.Fatal(err)
	}
	r := out.Data["report"].(string)
	for _, vietato := range []string{"![img](", "[clicca](", " <img", "\n# Titolo finto", "evil|host"} {
		if strings.Contains(r, vietato) {
			t.Errorf("%q non protetto:\n%s", vietato, r)
		}
	}
	// Ogni riga della tabella dei piu' gravi deve avere lo stesso numero di
	// separatori non protetti: un '|' nel titolo romperebbe le colonne.
	for _, riga := range strings.Split(r, "\n") {
		if strings.HasPrefix(riga, "| 1 |") {
			if n := strings.Count(strings.ReplaceAll(riga, `\|`, ""), "|"); n != 7 {
				t.Errorf("colonne rotte (%d separatori): %s", n, riga)
			}
		}
	}
}

func TestReportTestoSemplice(t *testing.T) {
	out, err := run(t, map[string]any{"format": "text", "min_severity": "medium", "top_n": 2, "group_by_asset": false},
		map[string]any{"findings": campione()})
	if err != nil {
		t.Fatal(err)
	}
	r := out.Data["report"].(string)
	if strings.Contains(r, "**") || strings.Contains(r, "\\") || strings.Contains(r, "Per asset") {
		t.Fatalf("testo con markup o sezione per asset:\n%s", r)
	}
	if !strings.Contains(r, "3 finding su 2 asset") || !strings.Contains(r, "I 2 più gravi") || strings.Contains(r, "SSH aperto") {
		t.Fatalf("filtro o top N sbagliati:\n%s", r)
	}
}

func TestReportTetti(t *testing.T) {
	var molti []any
	for i := 0; i < 30; i++ {
		molti = append(molti, map[string]any{"asset": "h", "kind": "k", "key": string(rune('a' + i)), "title": "t"})
	}
	out, err := run(t, map[string]any{"max_per_asset": 5, "top_n": -1}, map[string]any{"findings": molti})
	if err != nil {
		t.Fatal(err)
	}
	r := out.Data["report"].(string)
	if !strings.Contains(r, "e altri 25 finding") || strings.Contains(r, "più gravi") {
		t.Fatalf("tetti non applicati:\n%s", r)
	}
}

func TestReportVuotoENonValidi(t *testing.T) {
	out, err := run(t, nil, map[string]any{"findings": []any{}})
	if err != nil || !strings.Contains(out.Data["report"].(string), "Nessun finding") {
		t.Fatalf("lista vuota: %v %v", out.Data, err)
	}
	casi := []map[string]any{
		{"format": "html"}, {"top_n": 1000}, {"max_assets": -1}, {"min_severity": "boh"}, {"sconosciuto": 1},
	}
	for _, c := range casi {
		if _, err := run(t, c, map[string]any{"findings": campione()}); err == nil {
			t.Errorf("%v: doveva fallire", c)
		}
	}
	if _, err := run(t, nil, nil); err == nil {
		t.Error("senza ingresso doveva fallire")
	}
	if _, err := run(t, nil, map[string]any{"findings": "testo"}); err == nil {
		t.Error("ingresso non lista doveva fallire")
	}
}
