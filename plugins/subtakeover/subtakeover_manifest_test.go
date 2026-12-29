package main

import (
	"encoding/json"
	"fmt"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestManifest(t *testing.T) {
	m := subtakeover{}.Manifest()
	if m.APIVersion != plugincontract.APIVersion || m.Name != "subdomain-takeover" {
		t.Fatalf("manifest: %+v", m)
	}
	var schema map[string]any
	if err := json.Unmarshal(m.ConfigSchema, &schema); err != nil {
		t.Fatalf("schema non valido: %v", err)
	}
}

// Gli esempi passano dalla stessa validazione di Execute.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, subtakeover{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		cfg, err := leggiConfig(raw)
		if err != nil {
			return err
		}
		for _, h := range cfg.Hosts {
			if _, ok := NormalizzaHost(h); !ok {
				return fmt.Errorf("nome %q non valido", h)
			}
		}
		return nil
	})
}
