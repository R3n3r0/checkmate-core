package main

import (
	"errors"
	"testing"

	"go-va-continous-scanner/plugins/manifestcheck"
)

// Gli esempi devono superare i controlli che Execute fa sulla config: le porte
// sono obbligatorie, l'host può arrivare dal nodo a monte.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, helloScan{}.Manifest(), func(c config) error {
		if len(c.Ports) == 0 {
			return errors.New("nessuna porta specificata")
		}
		for _, p := range c.Ports {
			if p < 1 || p > 65535 {
				return errors.New("porta fuori intervallo")
			}
		}
		return nil
	})
}
