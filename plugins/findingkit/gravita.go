package findingkit

import (
	"go-va-continous-scanner/plugincontract"
	"strings"
)

// --- gravità --------------------------------------------------------------

// Gravita converte una stringa in gravità; ok=false se non è una delle cinque.
func Gravita(s string) (plugincontract.Severity, bool) {
	g := plugincontract.Severity(strings.ToLower(strings.TrimSpace(s)))
	return g, g.Valid()
}

// PerRank è l'inverso di Severity.Rank, con i limiti agli estremi.
func PerRank(r int) plugincontract.Severity {
	switch {
	case r <= 0:
		return plugincontract.SeverityInfo
	case r == 1:
		return plugincontract.SeverityLow
	case r == 2:
		return plugincontract.SeverityMedium
	case r == 3:
		return plugincontract.SeverityHigh
	default:
		return plugincontract.SeverityCritical
	}
}

// Massima ritorna la più grave fra a e b.
func Massima(a, b plugincontract.Severity) plugincontract.Severity {
	if b.Rank() > a.Rank() {
		return b
	}
	return a
}
