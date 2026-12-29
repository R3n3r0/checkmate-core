package main

import (
	"fmt"
	"strings"
)

// riepilogo e' la riga del piano che legge chi approva.
func riepilogo(v VocePiano) string {
	if v.Tipo == tipoBump {
		s := fmt.Sprintf("%s: %s %s -> %s", v.File, v.Pacchetto, v.Da, v.A)
		if len(v.Vulnerabilita) > 0 {
			s += " (" + strings.Join(primi(v.Vulnerabilita, 5), ", ") + ")"
		}
		return s
	}
	return fmt.Sprintf("%s: %s, %d righe (%s)", v.File, v.Modello, len(v.Modifiche), strings.Join(primi(v.Check, 5), ", "))
}

func primi(l []string, n int) []string {
	if len(l) <= n {
		return l
	}
	return append(append([]string(nil), l[:n]...), fmt.Sprintf("+%d", len(l)-n))
}

func contiene(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
