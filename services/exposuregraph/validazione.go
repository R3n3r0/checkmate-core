package exposuregraph

// Validatori e normalizzatori dei campi della config.

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/findings"
)

// intero applica il default a 0 e rifiuta i valori fuori da [min, max].
func intero(v, def, min, max int, nome string) (int, error) {
	switch {
	case v == 0:
		return def, nil
	case v < min || v > max:
		return 0, fmt.Errorf("%s %d fuori scala (%d-%d)", nome, v, min, max)
	}
	return v, nil
}

func kebabValido(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	return s, len(s) <= 100 && kebab.MatchString(s)
}

func tagValido(s string) (string, bool) { return findings.NormalizeTag(s) }

// hostValido accetta un host o un asset e lo riduce all'host (minuscolo);
// un'etichetta di entità senza host (prod/deployment/api) resta com'è, in
// minuscolo, e si confronta con l'etichetta.
func hostValido(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || utf8.RuneCountInString(s) > 255 || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "", false
	}
	if h := plugincontract.HostOf(s); h != "" && strings.Contains(s, "://") {
		return h, true
	}
	return strings.ToLower(s), true
}

// insieme valida una lista della config: al massimo MaxVoci valori, ognuno
// ripulito da norm. Assente = def; una lista vuota esplicita = nessun valore.
func insieme(v []string, def []string, nome string, norm func(string) (string, bool)) (map[string]bool, error) {
	if v == nil {
		v = def
	}
	if len(v) > MaxVoci {
		return nil, fmt.Errorf("%s: al massimo %d valori", nome, MaxVoci)
	}
	out := map[string]bool{}
	for _, s := range v {
		n, ok := norm(s)
		if !ok {
			return nil, fmt.Errorf("%s: valore %q non valido", nome, troncato(s, 50))
		}
		out[n] = true
	}
	return out, nil
}

func troncato(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}
