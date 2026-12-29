package main

import (
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugins/examplekit"
)

func TestEsempi(t *testing.T) {
	examplekit.Verifica(t, correlate{}.Manifest(), func(raw json.RawMessage) error {
		// rules arriva dal form come testo JSON: Elenco lo accetta e lo
		// decodifica, rifiutando anche lì i campi sconosciuti.
		var c config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		_, _, err := leggiConfig(raw)
		return err
	})
}
