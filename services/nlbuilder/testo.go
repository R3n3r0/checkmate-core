package nlbuilder

import (
	"strings"
	"unicode/utf8"
)

// tronca accorcia s a n caratteri, con i puntini.
func tronca(s string, n int) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}
