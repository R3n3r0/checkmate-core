package main

import (
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

var (
	etichetta = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	tld       = regexp.MustCompile(`^([a-z]{2,63}|xn--[a-z0-9-]{1,59})$`)
)

// NormalizzaDominio valida un nome di dominio e lo porta in forma ASCII
// minuscola (gli IDN diventano punycode). Niente URL, IP, underscore o
// etichette vuote.
func NormalizzaDominio(s string) (string, error) {
	s = strings.TrimSuffix(strings.TrimSpace(s), ".")
	if s == "" {
		return "", fmt.Errorf("dominio vuoto")
	}
	if len(s) > 253*4 {
		return "", fmt.Errorf("dominio oltre 253 caratteri")
	}
	if strings.ContainsAny(s, "/:@?# \t") {
		return "", fmt.Errorf("dominio non valido: %q — indica un nome, non una URL", tronca(s, 80))
	}
	a, err := idna.Lookup.ToASCII(s)
	if err != nil {
		return "", fmt.Errorf("dominio non valido: %q", tronca(s, 80))
	}
	a = strings.ToLower(a)
	if len(a) > 253 {
		return "", fmt.Errorf("dominio oltre 253 caratteri")
	}
	parti := strings.Split(a, ".")
	if len(parti) < 2 {
		return "", fmt.Errorf("dominio non valido: %q — serve almeno un nome e un TLD", tronca(s, 80))
	}
	for _, p := range parti {
		if !etichetta.MatchString(p) {
			return "", fmt.Errorf("dominio non valido: %q", tronca(s, 80))
		}
	}
	if !tld.MatchString(parti[len(parti)-1]) {
		return "", fmt.Errorf("dominio non valido: %q — TLD non ammesso", tronca(s, 80))
	}
	return a, nil
}

// Registrabile riduce un nome al dominio registrato presso il registro: il
// suffisso pubblico ICANN piu' lungo, piu' un'etichetta. I suffissi privati
// della Public Suffix List (github.io, blogspot.com...) non contano: per il
// registro sono domini come gli altri.
func Registrabile(nome string) string {
	parti := strings.Split(nome, ".")
	suffisso := 1
	for k := len(parti) - 1; k >= 1; k-- {
		c := strings.Join(parti[len(parti)-k:], ".")
		if ps, icann := publicsuffix.PublicSuffix(c); icann && ps == c {
			suffisso = k
			break
		}
	}
	if suffisso >= len(parti) {
		return nome
	}
	return strings.Join(parti[len(parti)-suffisso-1:], ".")
}
