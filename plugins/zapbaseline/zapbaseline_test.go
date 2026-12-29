package main

import (
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugins/manifestcheck"
)

const proxyProva = "http://checkmate:0123456789abcdef0123456789abcdef@127.0.0.1:41234"

// --- manifest e config ---

func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, zapbaseline{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		cfg, err := leggiConfig(raw)
		if err != nil {
			return err
		}
		_, err = Valida(cfg)
		return err
	})
}

func TestValidaRifiuta(t *testing.T) {
	casi := map[string]string{
		"spider lungo":       `{"spider_minutes":10}`,
		"profondita":         `{"spider_depth":50}`,
		"figli":              `{"spider_max_children":-1}`,
		"attesa":             `{"passive_wait_minutes":9}`,
		"heap":               `{"heap_mb":4096}`,
		"timeout corto":      `{"timeout_ms":1000}`,
		"timeout stretto":    `{"timeout_ms":120000,"spider_minutes":5,"passive_wait_minutes":5}`,
		"rischio":            `{"min_risk":"critical"}`,
		"confidenza":         `{"min_confidence":"certa"}`,
		"raggruppa":          `{"group_by":"host"}`,
		"escluso relativo":   `{"exclude_paths":["logout"]}`,
		"escluso con spazio": `{"exclude_paths":["/a b"]}`,
		"regola":             `{"disable_rules":[-3]}`,
		"spec ftp":           `{"spec_url":"ftp://x.example/openapi.json"}`,
		"spec credenziali":   `{"spec_url":"https://u:p@x.example/openapi.json"}`,
	}
	for nome, raw := range casi {
		cfg, err := leggiConfig(json.RawMessage(raw))
		if err != nil {
			continue
		}
		if _, err := Valida(cfg); err == nil {
			t.Errorf("%s: config accettata: %s", nome, raw)
		}
	}
	if _, err := leggiConfig(json.RawMessage(`{"active_scan":true}`)); err == nil {
		t.Error("campo sconosciuto accettato")
	}
}

func TestBersaglio(t *testing.T) {
	casi := []struct{ in, url, origine string }{
		{"https://User:Pw@WWW.Example.com/app?token=x#f", "https://www.example.com/app", "https://www.example.com"},
		{"www.example.com", "https://www.example.com/", "https://www.example.com"},
		{"http://10.0.0.5:8080", "http://10.0.0.5:8080/", "http://10.0.0.5:8080"},
		{"https://[2001:db8::1]:8443/x", "https://[2001:db8::1]:8443/x", "https://[2001:db8::1]:8443"},
		{"https://shop.example:443/", "https://shop.example/", "https://shop.example"},
	}
	for _, c := range casi {
		b, err := Bersaglio(c.in)
		if err != nil {
			t.Errorf("%s: %v", c.in, err)
			continue
		}
		if b.url != c.url || b.origine != c.origine {
			t.Errorf("%s: url %q origine %q", c.in, b.url, b.origine)
		}
	}
	for _, in := range []string{"ftp://x.example", "https://-x.example", "https://a b", "", "javascript:alert(1)", "https://x_y.example"} {
		if _, err := Bersaglio(in); err == nil {
			t.Errorf("%q accettato", in)
		}
	}
}
