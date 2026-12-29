package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

// Gli esempi devono superare l'unico controllo di Execute: l'host.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, importInventory{}.Manifest(), func(c config) error {
		if strings.TrimSpace(c.Host) == "" {
			return errors.New("host mancante")
		}
		return nil
	})
}

// Una lista vuota scritta come [] deve arrivare a valle come lista vuota, non
// come null: baseline-diff rifiuta un baseline senza "expected".
func TestListaVuotaResta(t *testing.T) {
	out, err := importInventory{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"host":"203.0.113.50","expected_ports":[]}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(out.Data["baseline"])
	if !strings.Contains(string(b), `"expected":[]`) {
		t.Errorf("baseline = %s", b)
	}
}
