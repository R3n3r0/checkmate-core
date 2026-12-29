package main

import (
	"net/url"
	"regexp"
	"strings"
)

// ---------------------------------------------------------------------------
// Modelli di percorso

var (
	soloCifre  = regexp.MustCompile(`^\d+$`)
	uuidRe     = regexp.MustCompile(`^(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	esadecim   = regexp.MustCompile(`^(?i)[0-9a-f]{16,}$`)
	gettone    = regexp.MustCompile(`^[A-Za-z0-9_-]{20,}$`)
	conCifra   = regexp.MustCompile(`\d`)
	conLettera = regexp.MustCompile(`[A-Za-z]`)
	serieCifre = regexp.MustCompile(`\d{3,}`)
)

// Modello riduce il percorso di una URL a un modello: i segmenti numerici
// diventano {id}, gli UUID {uuid}, gli esadecimali lunghi {hash}, i gettoni
// lunghi con lettere e cifre {token}, e le serie di almeno 3 cifre dentro un
// segmento {n}. Due URL con lo stesso modello sono probabilmente la stessa
// pagina con dati diversi.
func Modello(u *url.URL, query bool) string {
	segmenti := strings.Split(u.Path, "/")
	for i, s := range segmenti {
		switch {
		case s == "":
		case soloCifre.MatchString(s):
			segmenti[i] = "{id}"
		case uuidRe.MatchString(s):
			segmenti[i] = "{uuid}"
		case esadecim.MatchString(s):
			segmenti[i] = "{hash}"
		case gettone.MatchString(s) && conCifra.MatchString(s) && conLettera.MatchString(s):
			segmenti[i] = "{token}"
		default:
			segmenti[i] = serieCifre.ReplaceAllString(s, "{n}")
		}
	}
	m := strings.Join(segmenti, "/")
	if m == "" {
		m = "/"
	}
	if query {
		if p := parametri(u); len(p) > 0 {
			m += "?" + strings.Join(p, "&")
		}
	}
	return m
}
