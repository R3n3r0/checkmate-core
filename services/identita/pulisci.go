package identita

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// pulisci toglie i caratteri di controllo, tiene al massimo n byte senza
// spezzare un carattere e toglie gli spazi ai lati, in quest'ordine: uno
// spazio rimasto scoperto da un carattere di controllo tolto ("anna \x01") o
// dal troncamento non resta nel valore. Così pulisci è idempotente, e il
// valore riletto da Decodifica (che ripassa da qui) è uguale a quello
// salvato: altrimenti chi lancia, salvato come "anna", e chi decide, "anna ",
// non coinciderebbero.
func pulisci(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if len(s) > n {
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n]
	}
	return strings.TrimSpace(s)
}
