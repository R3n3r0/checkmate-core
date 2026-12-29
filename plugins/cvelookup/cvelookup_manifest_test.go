package main

import (
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestManifest(t *testing.T) {
	m := cvelookup{}.Manifest()
	var schema map[string]any
	if err := json.Unmarshal(m.ConfigSchema, &schema); err != nil {
		t.Fatalf("schema: %v", err)
	}
	ok := false
	for _, o := range m.Outputs {
		ok = ok || (o.Name == plugincontract.FindingsPort && o.Type == plugincontract.TypeFindings)
	}
	if !ok || m.Name != "cve-lookup" {
		t.Fatalf("manifest: %+v", m)
	}
}

// Gli esempi passano da leggiConfig e Raccogli, come in Execute: cosi' anche
// i CPE indicati in configurazione devono essere validi.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, cvelookup{}.Manifest(), func(c config) error {
		b, err := json.Marshal(c)
		if err != nil {
			return err
		}
		cfg, err := leggiConfig(b)
		if err != nil {
			return err
		}
		_, err = Raccogli(cfg, map[string]any{})
		return err
	})
}
