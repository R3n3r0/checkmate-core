package webmatch

import "regexp"

// segnaposto riconosce i valori d'esempio e le interpolazioni: non sono
// segreti veri, e la documentazione delle librerie ne e' piena.
var segnaposto = regexp.MustCompile(`(?i)example|placeholder|changeme|dummy|sample|redacted|your[_-]?(?:api|key|token|secret)|insert[_-]?|replace[_-]?me|xxxxxx|\*\*\*\*|<[a-z_-]+>|\$\{|\{\{|process\.env`)

// Segnaposto dice se un valore e' un esempio o un'interpolazione, non un
// segreto reale.
func Segnaposto(valore string) bool {
	return segnaposto.MatchString(valore)
}

// Ripetuto dice se un valore contiene una sequenza di 8 caratteri uguali di
// fila (changeme a parte, un aaaaaaaa non e' un segreto): un indizio forte di
// valore fittizio.
func Ripetuto(valore string) bool {
	n, prec := 0, rune(0)
	for _, r := range valore {
		if r == prec {
			n++
			if n >= 7 {
				return true
			}
		} else {
			n, prec = 0, r
		}
	}
	return false
}
