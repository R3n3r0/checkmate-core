package main

import (
	"testing"

	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, notify{}.Manifest(), func(config) error { return nil })
}
