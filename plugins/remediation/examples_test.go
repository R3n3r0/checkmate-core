package main

import (
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugins/examplekit"
)

func TestEsempi(t *testing.T) {
	examplekit.Verifica(t, remediation{}.Manifest(), func(raw json.RawMessage) error {
		// kb è testo JSON, come lo scrive il form.
		var c config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		_, err := leggiConfig(raw)
		return err
	})
}
