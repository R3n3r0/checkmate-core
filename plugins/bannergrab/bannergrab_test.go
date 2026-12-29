package main

import (
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

// Gli esempi passano da leggiConfig come in Execute (default e tetti) e, se
// indicano l'host, anche da bersaglio, che verifica host, porte e durata nel
// caso peggiore.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, bannergrab{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		cfg, err := leggiConfig(raw)
		if err != nil {
			return err
		}
		if cfg.Host == "" {
			return nil
		}
		_, err = bersaglio(cfg, nil)
		return err
	})
}

func TestManifest(t *testing.T) {
	m := bannergrab{}.Manifest()
	var schema map[string]any
	if m.Name != "banner-grab" || m.APIVersion != plugincontract.APIVersion || json.Unmarshal(m.ConfigSchema, &schema) != nil {
		t.Fatalf("manifest: %+v", m)
	}
	ok := false
	for _, p := range m.Outputs {
		ok = ok || (p.Name == plugincontract.FindingsPort && p.Type == plugincontract.TypeFindings)
	}
	if !ok {
		t.Error("porta findings mancante")
	}
}
