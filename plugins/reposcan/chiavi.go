package main

import (
	"regexp"
	"strings"
)

// --- chiavi ---

var (
	caratteriKey   = regexp.MustCompile(`[^A-Za-z0-9._/@:+-]`)
	caratteriRule  = regexp.MustCompile(`[^a-z0-9._-]`)
	caratteriRegSA = regexp.MustCompile(`[^A-Za-z0-9._-]`)
)

// parteChiave pulisce un pezzo di chiave come iac-scan: niente spazi ne'
// caratteri di controllo, al massimo maxParteChiave caratteri (la coda, per
// un percorso).
func parteChiave(s string) string {
	s = caratteriKey.ReplaceAllString(strings.TrimSpace(s), "_")
	s = strings.Trim(s, "/")
	if len(s) > maxParteChiave {
		s = s[len(s)-maxParteChiave:]
	}
	return s
}
