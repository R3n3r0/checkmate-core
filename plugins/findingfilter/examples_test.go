package main

import (
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugins/examplekit"
)

func TestEsempi(t *testing.T) {
	examplekit.Verifica(t, findingFilter{}.Manifest(), func(raw json.RawMessage) error {
		// rules è testo JSON, come lo scrive il form: Elenco lo decodifica
		// rifiutando i campi sconosciuti anche dentro le regole.
		var c config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		_, err := leggiConfig(raw)
		return err
	})
}
