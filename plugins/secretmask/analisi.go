package secretmask

import (
	"fmt"
	"math"
	"strings"
)

// Trapela dice se uno dei segreti compare in v, percorrendo stringhe, mappe,
// liste e struct gia' serializzati come JSON generico (map[string]any,
// []any). Serve ai test dei plugin: "nessun segreto in result, findings,
// errori".
func Trapela(v any, segreti ...string) bool {
	var norm []string
	for _, s := range segreti {
		if s = Normalizza(s); len(s) >= 8 {
			norm = append(norm, s)
		}
	}
	if len(norm) == 0 {
		return false
	}
	var visita func(any) bool
	visita = func(x any) bool {
		switch t := x.(type) {
		case string:
			for _, s := range norm {
				if strings.Contains(t, s) {
					return true
				}
			}
		case []byte:
			return visita(string(t))
		case error:
			return t != nil && visita(t.Error())
		case map[string]any:
			for k, e := range t {
				if visita(k) || visita(e) {
					return true
				}
			}
		case []any:
			for _, e := range t {
				if visita(e) {
					return true
				}
			}
		case []string:
			for _, e := range t {
				if visita(e) {
					return true
				}
			}
		case []map[string]any:
			for _, e := range t {
				if visita(e) {
					return true
				}
			}
		case fmt.Stringer:
			return visita(t.String())
		}
		return false
	}
	return visita(v)
}

// Entropia ritorna l'entropia di Shannon in bit per carattere. Le regole la
// usano solo come filtro dopo un match (un valore "changeme" non e' una
// chiave), mai come rilevatore da sola: da sola produce soprattutto falsi
// positivi su hash e id.
func Entropia(s string) float64 {
	if s == "" {
		return 0
	}
	conta := map[rune]int{}
	n := 0
	for _, r := range s {
		conta[r]++
		n++
	}
	h := 0.0
	for _, c := range conta {
		p := float64(c) / float64(n)
		h -= p * math.Log2(p)
	}
	return h
}
