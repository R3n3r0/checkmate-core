package main

import (
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugins/manifestcheck"
)

// --- manifest e config ---

// TestEsempiManifest fa passare la config di ogni esempio da leggiConfig,
// la stessa validazione di Execute.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, endpointcoverage{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		_, err = leggiConfig(raw)
		return err
	})
}

func TestConfigRifiutata(t *testing.T) {
	casi := map[string]string{
		"senza fonti":        `{"tenant_id":"contoso.onmicrosoft.com","client_id":"00000000-0000-0000-0000-000000000000","client_secret_env":"E"}`,
		"fonte ignota":       `{"providers":["crowdstrike"],"tenant_id":"contoso.onmicrosoft.com","client_id":"00000000-0000-0000-0000-000000000000","client_secret_env":"E"}`,
		"client id non guid": `{"providers":["defender"],"tenant_id":"contoso.onmicrosoft.com","client_id":"app","client_secret_env":"E"}`,
		"mdm senza intune":   `{"providers":["defender"],"tenant_id":"contoso.onmicrosoft.com","client_id":"00000000-0000-0000-0000-000000000000","client_secret_env":"E","require_mdm":true}`,
		"url in config":      `{"providers":["defender"],"tenant_id":"contoso.onmicrosoft.com","client_id":"00000000-0000-0000-0000-000000000000","client_secret_env":"E","api_url":"https://x"}`,
		"regione ignota":     `{"providers":["defender"],"tenant_id":"contoso.onmicrosoft.com","client_id":"00000000-0000-0000-0000-000000000000","client_secret_env":"E","defender_region":"mars"}`,
	}
	for nome, raw := range casi {
		if _, err := leggiConfig(json.RawMessage(raw)); err == nil {
			t.Errorf("%s: config accettata", nome)
		}
	}
	c, err := leggiConfig(json.RawMessage(`{"providers":["defender"],"tenant_id":"contoso.onmicrosoft.com","client_id":"00000000-0000-0000-0000-000000000000","client_secret_env":"s3greto!"}`))
	if err == nil {
		if _, err := preparaOpzioni(c); err == nil {
			t.Fatal("valore del segreto al posto del nome accettato")
		}
	}
}
