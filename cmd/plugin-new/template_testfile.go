package main

var testTmpl = mustTemplate("main_test.go", `package main

import (
	"context"
	"encoding/json"
	"testing"

	"[[.Module]]/plugincontract"
)

// run esegue il plugin in-process, come farebbe il runtime .so.
func run(t *testing.T, cfg map[string]any, data map[string]any) (plugincontract.Output, error) {
	t.Helper()
	var raw json.RawMessage
	if cfg != nil {
		b, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		raw = b
	}
	return plugin{}.Execute(context.Background(), plugincontract.Input{Config: raw, Data: data})
}

// viaWire fa fare all'output il giro per JSON che fa nel runtime subprocess:
// dopo, i numeri sono float64, le liste []any e gli oggetti map[string]any.
// È così che lo vedono i nodi a valle.
func viaWire(t *testing.T, out plugincontract.Output) plugincontract.Output {
	t.Helper()
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("output non serializzabile: %v", err)
	}
	var back plugincontract.Output
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	return back
}

func TestManifest(t *testing.T) {
	m := plugin{}.Manifest()
	if m.APIVersion != plugincontract.APIVersion {
		t.Fatalf("api_version %d, l'host vuole %d", m.APIVersion, plugincontract.APIVersion)
	}
	if m.Name != "[[.Name]]" || m.Version == "" {
		t.Fatalf("identità incompleta: %q %q", m.Name, m.Version)
	}
	var schema map[string]any
	if err := json.Unmarshal(m.ConfigSchema, &schema); err != nil {
		t.Fatalf("config_schema non è JSON valido: %v", err)
	}
	seen := map[string]bool{}
	for _, p := range m.Outputs {
		if seen[p.Name] {
			t.Fatalf("porta di uscita duplicata: %q", p.Name)
		}
		seen[p.Name] = true
	}
[[- if .Findings]]
	found := false
	for _, p := range m.Outputs {
		if p.Name == plugincontract.FindingsPort {
			found = p.Type == plugincontract.TypeFindings
		}
	}
	if !found {
		t.Fatal("manca l'uscita findings di tipo findings")
	}
[[- end]]
}

func TestExecuteDaConfig(t *testing.T) {
	out, err := run(t, map[string]any{"target": "example.com"}, nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	w := viaWire(t, out)
	res, ok := w.Data["result"].(map[string]any)
	if !ok || res["target"] != "example.com" {
		t.Fatalf("result inatteso: %#v", w.Data["result"])
	}
	var render struct {
		Rows []map[string]any `+"`"+`json:"rows"`+"`"+`
	}
	if err := json.Unmarshal(out.Render, &render); err != nil || len(render.Rows) != 1 {
		t.Fatalf("render non adatto a ui table: %s", out.Render)
	}
[[- if .Findings]]

	lista, ok := w.Data[plugincontract.FindingsPort].([]any)
	if !ok {
		t.Fatalf("findings non è una lista: %#v", w.Data[plugincontract.FindingsPort])
	}
	for _, el := range lista {
		b, _ := json.Marshal(el)
		var f plugincontract.Finding
		if err := json.Unmarshal(b, &f); err != nil {
			t.Fatal(err)
		}
		if !f.Normalize() {
			t.Fatalf("finding incompleto: %+v", f)
		}
	}
[[- end]]
}

func TestExecuteDaIngresso(t *testing.T) {
	for _, target := range []string{"10.0.0.1", "::1", "host.example.com"} {
		out, err := run(t, nil, map[string]any{"target": target})
		if err != nil {
			t.Fatalf("%s: Execute: %v", target, err)
		}
		if res := out.Data["result"].(map[string]any); res["target"] != target {
			t.Fatalf("target inatteso: %v", res["target"])
		}
	}
}

func TestExecuteRifiutaInputNonValidi(t *testing.T) {
	casi := []struct {
		nome string
		cfg  map[string]any
		data map[string]any
	}{
		{"senza bersaglio", nil, nil},
		{"opzione al posto dell'host", map[string]any{"target": "-oN /etc/passwd"}, nil},
		{"spazi", map[string]any{"target": "a b"}, nil},
		{"ingresso non stringa", nil, map[string]any{"target": 42.0}},
		{"timeout fuori scala", map[string]any{"target": "example.com", "timeout_ms": 999999}, nil},
		{"campo sconosciuto", map[string]any{"target": "example.com", "tagret": "x"}, nil},
	}
	for _, c := range casi {
		if _, err := run(t, c.cfg, c.data); err == nil {
			t.Errorf("%s: atteso un errore", c.nome)
		}
	}
}

func TestExecuteRispettaCtx(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cfg, _ := json.Marshal(map[string]any{"target": "example.com"})
	if _, err := (plugin{}).Execute(ctx, plugincontract.Input{Config: cfg}); err == nil {
		t.Fatal("con ctx annullato Execute deve fallire")
	}
}
`)
