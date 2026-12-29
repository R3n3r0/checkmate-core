package main

import (
	"testing"

	"go-va-continous-scanner/plugins/manifestcheck"
)

// baseline-diff non ha configurazione: gli esempi hanno tutti {} e si
// distinguono per il workflow.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi[struct{}](t, baselineDiff{}.Manifest(), nil)
}
