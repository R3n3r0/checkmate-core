package enrich

import (
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"strings"
)

// Gravita'

// Max ritorna la gravita' piu' alta.
func Max(a, b plugincontract.Severity) plugincontract.Severity {
	if b.Rank() > a.Rank() {
		return b
	}
	return a
}

// DaCVSS applica le fasce del CVSS v3 (0 = info).
func DaCVSS(p float64) plugincontract.Severity {
	switch {
	case p >= 9:
		return plugincontract.SeverityCritical
	case p >= 7:
		return plugincontract.SeverityHigh
	case p >= 4:
		return plugincontract.SeverityMedium
	case p > 0:
		return plugincontract.SeverityLow
	}
	return plugincontract.SeverityInfo
}

// LeggiGravita valida una gravita' della config.
func LeggiGravita(campo, v string, def plugincontract.Severity) (plugincontract.Severity, error) {
	if strings.TrimSpace(v) == "" {
		return def, nil
	}
	s := plugincontract.Severity(strings.ToLower(strings.TrimSpace(v)))
	if !s.Valid() {
		return "", fmt.Errorf("%s %q non valida (info, low, medium, high, critical)", campo, v)
	}
	return s, nil
}
