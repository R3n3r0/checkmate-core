package main

import (
	"html"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// stessaOrigine confronta il sito del rapporto ("https://www.example.com" o
// con la porta) con l'origine del bersaglio.
func stessaOrigine(sito string, b bersaglio) bool {
	u, err := url.Parse(strings.TrimSpace(sito))
	if err != nil || u.Host == "" {
		return false
	}
	porta := 443
	if strings.EqualFold(u.Scheme, "http") {
		porta = 80
	}
	if p := u.Port(); p != "" {
		porta, _ = strconv.Atoi(p)
	}
	return strings.EqualFold(u.Scheme, b.schema) && strings.EqualFold(u.Hostname(), b.host) && porta == b.porta
}

var (
	reNumero = regexp.MustCompile(`^\d+$`)
	reUUID   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reHex    = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	reToken  = regexp.MustCompile(`^[A-Za-z0-9_-]{24,}$`)
	reData   = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
)

// maxSegmenti e' la profondita' del modello di path: oltre, i segmenti
// diventano un solo "*".
const maxSegmenti = 8

// ModelloPath riduce la URL di un'istanza al modello di path della Key: niente
// query, segmenti variabili sostituiti ({n}, {uuid}, {hex}, {token},
// {date}), al massimo maxSegmenti segmenti. "/" per la radice. Due pagine
// prodotto /item/1 e /item/2 sono lo stesso finding, non due.
func ModelloPath(grezza string) string {
	u, err := url.Parse(strings.TrimSpace(grezza))
	if err != nil {
		return "/"
	}
	p := u.EscapedPath()
	if p == "" || p == "/" {
		return "/"
	}
	seg := strings.Split(strings.Trim(p, "/"), "/")
	out := make([]string, 0, len(seg))
	for i, s := range seg {
		if i == maxSegmenti {
			out = append(out, "*")
			break
		}
		switch {
		case s == "":
			continue
		case reNumero.MatchString(s):
			s = "{n}"
		case reUUID.MatchString(s):
			s = "{uuid}"
		case reData.MatchString(s):
			s = "{date}"
		case reHex.MatchString(s):
			s = "{hex}"
		case reToken.MatchString(s) && strings.ContainsAny(s, "0123456789"):
			s = "{token}"
		case len(s) > 64:
			s = s[:64]
		}
		out = append(out, s)
	}
	m := "/" + strings.Join(out, "/")
	if len(m) > 300 {
		m = m[:300]
	}
	return m
}

// senzaQuery toglie credenziali, query e frammento: la query di una URL
// visitata dallo spider puo' contenere un token.
func senzaQuery(s string) string {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	u.User, u.RawQuery, u.Fragment, u.ForceQuery = nil, "", "", false
	return testo(u.String(), 500)
}

var tagHTML = regexp.MustCompile(`<[^>]*>`)

// testoHTML toglie i tag (ZAP scrive descrizione e soluzione in HTML) e
// decodifica le entita'.
func testoHTML(s string, n int) string {
	s = tagHTML.ReplaceAllString(s, " ")
	return testo(html.UnescapeString(s), n)
}

var reURL = regexp.MustCompile(`https?://[^\s<>"]+`)

func riferimenti(s string) []string {
	var out []string
	for _, u := range reURL.FindAllString(s, -1) {
		if len(out) == 5 {
			break
		}
		out = append(out, testo(u, 300))
	}
	return out
}

// testo toglie i caratteri di controllo, comprime gli spazi e tronca: i
// valori del rapporto vengono dal sito.
func testo(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		s = string(r[:n]) + "…"
	}
	return s
}

func limita(l []string, n int) []string {
	if len(l) > n {
		return l[:n]
	}
	return l
}
