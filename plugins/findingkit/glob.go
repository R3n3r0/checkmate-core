package findingkit

import "strings"

// --- glob -----------------------------------------------------------------

// Glob confronta s con un pattern in cui "*" vale qualunque sequenza (anche
// vuota, anche con "/") e "?" un carattere. Il confronto non distingue le
// maiuscole. Niente classi, niente escape: è pensato per asset, kind e key
// scritti a mano in una config.
func Glob(pattern, s string) bool {
	p := []rune(strings.ToLower(pattern))
	t := []rune(strings.ToLower(s))
	pi, ti := 0, 0
	stella, ripresa := -1, 0
	for ti < len(t) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == t[ti]):
			pi++
			ti++
		case pi < len(p) && p[pi] == '*':
			stella, ripresa = pi, ti
			pi++
		case stella >= 0:
			pi = stella + 1
			ripresa++
			ti = ripresa
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// GlobUno dice se s corrisponde ad almeno uno dei pattern. Una lista vuota
// corrisponde a tutto.
func GlobUno(pattern []string, s string) bool {
	if len(pattern) == 0 {
		return true
	}
	for _, p := range pattern {
		if Glob(p, s) {
			return true
		}
	}
	return false
}

// Specificita misura quanto un glob è preciso: i caratteri letterali contano,
// i jolly no. Serve a scegliere fra più pattern che corrispondono.
func Specificita(pattern string) int {
	n := 0
	for _, c := range pattern {
		if c != '*' && c != '?' {
			n++
		}
	}
	return n
}
