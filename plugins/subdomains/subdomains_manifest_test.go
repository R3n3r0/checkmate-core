package main

import (
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestManifest(t *testing.T) {
	m := subdomains{}.Manifest()
	var schema map[string]any
	if err := json.Unmarshal(m.ConfigSchema, &schema); err != nil {
		t.Fatalf("schema: %v", err)
	}
	ok := false
	for _, o := range m.Outputs {
		ok = ok || (o.Name == plugincontract.FindingsPort && o.Type == plugincontract.TypeFindings)
	}
	if !ok || m.Name != "subdomain-enum" {
		t.Fatalf("manifest: %+v", m)
	}
}

// TestEsempiManifest fa passare la config di ogni esempio dalla stessa
// validazione di Execute, dominio compreso.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, subdomains{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		cfg, err := leggiConfig(raw)
		if err != nil {
			return err
		}
		if cfg.Domain != "" {
			_, err = ValidaDominio(cfg.Domain)
		}
		return err
	})
}
