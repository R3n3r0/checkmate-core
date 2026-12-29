// Package findingkit contiene la logica condivisa dai plugin che lavorano sui
// finding prodotti a monte invece di scansionare: risk-score,
// finding-correlate, compliance-map, remediation-advisor, finding-filter e
// llm-triage. Non è un plugin.
//
// Raccoglie i finding da qualunque forma arrivino (la lista di un nodo,
// la lista di liste di collect, l'oggetto di merge), li normalizza e li
// deduplica con la stessa regola dell'host (services/findings: a parità di
// impronta vince la gravità più alta) in raccogli.go; classifica i kind
// derivati in kind.go; offre poi i piccoli strumenti che quei plugin
// condividono: glob, host di un asset, porta effettiva, letture tolleranti
// delle evidenze, ordinamento deterministico.
package findingkit

import (
	"sort"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

// Ordina mette i finding in un ordine stabile e indipendente dall'arrivo:
// gravità decrescente, poi asset, kind, key.
func Ordina(fs []plugincontract.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if ra, rb := a.Severity.Rank(), b.Severity.Rank(); ra != rb {
			return ra > rb
		}
		if x, y := strings.ToLower(a.Asset), strings.ToLower(b.Asset); x != y {
			return x < y
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Key < b.Key
	})
}
