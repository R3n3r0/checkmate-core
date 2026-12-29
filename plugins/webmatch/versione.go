package webmatch

import (
	"regexp"
	"strings"
)

// versioneOK accetta solo cio' che sembra una versione: entra in titoli,
// chiavi e CPE. Esempi validi: 1, 1.2, 1.2.3, 2.0.0-beta.
var versioneOK = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){0,4}(?:[a-z0-9.-]{0,12})$`)

// Versione estrae una versione plausibile dai gruppi di cattura di un match.
// m e' il risultato di FindStringSubmatch: m[0] e' il match intero, m[1:] i
// gruppi. Ritorna il primo gruppo che somiglia a una versione, "" se nessuno.
// Il primo gruppo di un'espressione di firma, per convenzione, e' la versione.
func Versione(m []string) string {
	for _, v := range m[1:] {
		v = strings.TrimRight(strings.TrimSpace(v), ".")
		if v != "" && versioneOK.MatchString(v) && len(v) <= 30 {
			return v
		}
	}
	return ""
}
