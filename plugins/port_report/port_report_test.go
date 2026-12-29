package main

import (
	"testing"

	"go-va-continous-scanner/plugins/manifestcheck"
)

// port-report non ha configurazione: gli esempi devono avere una config vuota,
// e la decodifica in struct{} rifiuta qualunque campo.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi[struct{}](t, portReport{}.Manifest(), nil)
}
