package main

import (
	"fmt"
	"testing"

	"go-va-continous-scanner/plugins/manifestcheck"
)

// TestEsempiManifest passa gli esempi dagli stessi controlli di Execute:
// min_severity valida e regole (eventuali) che compilano nel motore.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, detect{}.Manifest(), func(c config) error {
		if c.MinGravita != "" && !c.MinGravita.Valid() {
			return fmt.Errorf("min_severity %q non valida", c.MinGravita)
		}
		_, err := motoreDa(c, nil)
		return err
	})
}
