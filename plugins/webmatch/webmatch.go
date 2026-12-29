// Package webmatch raccoglie gli atomi di matching condivisi dai plugin che
// riconoscono tecnologie, segreti e pattern in una risposta HTTP: trasformare
// un match di un'espressione in un segnale affidabile. Non e' un motore di
// regole (ogni plugin tiene il suo, con le sue sorgenti e i suoi pesi): sono i
// mattoni comuni su cui quei motori — e il futuro detect engine — si appoggiano.
//
// Qui non c'e' stato ne' I/O: ogni funzione e' pura, cosi' resta testabile da
// sola e riusabile senza sorprese.
package webmatch

import "strings"

// Prefiltro e' il gate a parole che fa girare un'espressione solo se vale la
// pena: almeno una delle parole deve comparire nel testo. E' un filtro di
// velocita', non di precisione (una regex e' molto piu' cara di una ricerca di
// sottostringa). Con parole vuote passa sempre.
//
// Il testo va passato gia' in minuscolo UNA volta dal chiamante: cosi' il
// confronto con molte espressioni non ripete l'abbassamento per ognuna.
func Prefiltro(testoMinuscolo string, parole []string) bool {
	if len(parole) == 0 {
		return true
	}
	for _, p := range parole {
		if strings.Contains(testoMinuscolo, p) {
			return true
		}
	}
	return false
}
