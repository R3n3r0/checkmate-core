package netguard

import (
	"go/build"
	"strings"
	"testing"
)

// netguard lo importano i plugin, e legge le voci degli ambiti con
// services/policy: tutti e due devono restare solo libreria standard, senza
// nulla dell'host.
func TestSoloLibreriaStandard(t *testing.T) {
	for _, dir := range []string{".", "../../services/policy"} {
		p, err := build.ImportDir(dir, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range p.Imports {
			if imp == "go-va-continous-scanner/services/policy" && dir == "." {
				continue
			}
			if primo, _, _ := strings.Cut(imp, "/"); strings.Contains(primo, ".") || strings.HasPrefix(imp, "go-va-continous-scanner/") {
				t.Errorf("%s importa %s: deve restare solo libreria standard", p.ImportPath, imp)
			}
		}
	}
}
