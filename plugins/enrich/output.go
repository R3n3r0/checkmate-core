package enrich

import (
	"encoding/json"
	"go-va-continous-scanner/plugincontract"
	"sort"
)

// Output

// Ordina mette i finding in ordine di gravita' decrescente, poi per asset,
// kind e key: l'uscita e' deterministica.
func Ordina(fs []plugincontract.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if a.Asset != b.Asset {
			return a.Asset < b.Asset
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Key < b.Key
	})
}

// Render costruisce il payload di una tabella.
func Render(righe []map[string]any) json.RawMessage {
	if righe == nil {
		righe = []map[string]any{}
	}
	b, _ := json.Marshal(map[string]any{"rows": righe})
	return b
}
