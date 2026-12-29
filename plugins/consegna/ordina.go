package consegna

import (
	"fmt"
	"sort"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

// Ordina mette le voci in ordine di gravita' decrescente, poi per asset,
// kind e key.
func Ordina(voci []Voce) {
	sort.SliceStable(voci, func(i, j int) bool {
		a, b := voci[i], voci[j]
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

// Soglia interpreta min_severity; vuota vale def.
func Soglia(s string, def plugincontract.Severity) (plugincontract.Severity, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return def, nil
	}
	sev := plugincontract.Severity(s)
	if !sev.Valid() {
		return "", fmt.Errorf("min_severity %q non valida (info, low, medium, high, critical)", s)
	}
	return sev, nil
}

// FiltraSoglia tiene le voci con gravita' almeno min e conta le altre.
func FiltraSoglia(voci []Voce, min plugincontract.Severity) (tenute []Voce, sotto int) {
	for _, v := range voci {
		if v.Severity.Rank() >= min.Rank() {
			tenute = append(tenute, v)
		} else {
			sotto++
		}
	}
	return tenute, sotto
}

// Etichetta e' l'etichetta di deduplicazione di un finding nei sistemi di
// ticketing: "checkmate-" piu' i primi 16 caratteri dell'impronta. 64 bit
// bastano a non collidere fra i finding di un'installazione, e l'etichetta
// resta corta (Jira e GitHub hanno limiti di lunghezza).
func Etichetta(impronta string) string {
	if len(impronta) > 16 {
		impronta = impronta[:16]
	}
	return "checkmate-" + impronta
}
