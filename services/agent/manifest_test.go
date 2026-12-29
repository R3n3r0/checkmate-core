package agent

import (
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/examplekit"
)

// Gli esempi del manifest passano la stessa validazione di un nodo salvato,
// contro un catalogo con i plugin che citano (schemi ridotti ai parametri di
// destinazione, categorie come nei manifest veri).
func TestEsempiManifest(t *testing.T) {
	catalogo := map[string]plugincontract.Manifest{}
	for id, m := range manifestFinti {
		catalogo[id] = m
	}
	schema := func(props string) json.RawMessage {
		return json.RawMessage(`{"type":"object","properties":{` + props + `}}`)
	}
	catalogo["http-exposure@subprocess"] = plugincontract.Manifest{Name: "http-exposure", APIVersion: 1, Category: plugincontract.CategoryWebAppScan,
		ConfigSchema: schema(`"url":{"type":"string"},"checks":{"type":"array","items":{"type":"string"}},"timeout_ms":{"type":"integer"}`)}
	catalogo["port-scan@subprocess"] = plugincontract.Manifest{Name: "port-scan", APIVersion: 1, Category: plugincontract.CategoryScan,
		ConfigSchema: schema(`"host":{"type":"string"},"ports":{"type":"string"},"timeout_ms":{"type":"integer"}`)}
	catalogo["ssh-audit@subprocess"] = plugincontract.Manifest{Name: "ssh-audit", APIVersion: 1, Category: plugincontract.CategoryScan,
		ConfigSchema: schema(`"host":{"type":"string"},"port":{"type":"integer"}`)}
	catalogo["smtp-check@subprocess"] = plugincontract.Manifest{Name: "smtp-check", APIVersion: 1, Category: plugincontract.CategoryScan,
		ConfigSchema: schema(`"host":{"type":"string"},"port":{"type":"integer"},"helo_name":{"type":"string"}`)}
	manifestOf := func(id string) (plugincontract.Manifest, bool) {
		m, ok := catalogo[id]
		return m, ok
	}

	examplekit.Verifica(t, Manifest(), func(raw json.RawMessage) error {
		var c Config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		_, err := parseConfig(raw, manifestOf)
		return err
	})

	// Gli ID citati devono corrispondere ai nomi dei plugin veri.
	nomi := examplekit.NomiPlugin(t)
	for _, e := range Manifest().Examples {
		var c Config
		_ = json.Unmarshal(e.Config, &c)
		for _, id := range c.AllowedTools {
			if m, ok := catalogo[id]; !ok || !nomi[m.Name] {
				t.Errorf("%s: strumento %q sconosciuto", e.Title, id)
			}
		}
	}
}
