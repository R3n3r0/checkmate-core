package main

import (
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugins/examplekit"
)

func TestEsempi(t *testing.T) {
	// Senza lista di host ammessi, come in un'installazione appena fatta.
	t.Setenv(EnvHostAmmessi, "")
	examplekit.Verifica(t, githubissue{}.Manifest(), func(raw json.RawMessage) error {
		var c config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		_, err := leggiConfig(raw)
		return err
	})
}
