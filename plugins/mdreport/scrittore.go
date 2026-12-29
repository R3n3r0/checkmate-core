package main

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/consegna"
)

// scrittore astrae le differenze fra Markdown e testo semplice: escape dei
// campi e forma di titoli, tabelle ed elenchi.
type scrittore struct {
	md bool
	b  strings.Builder
}

// t rende sicuro un campo non fidato su una riga.
func (s *scrittore) t(v string) string {
	if s.md {
		return consegna.EscapeMarkdown(v)
	}
	return consegna.Pulisci(v)
}

func (s *scrittore) riga(v string) { s.b.WriteString(v + "\n") }

func (s *scrittore) titolo(livello int, testo string) {
	if s.md {
		s.riga(strings.Repeat("#", livello) + " " + testo)
	} else {
		s.riga(testo)
		sottolineatura := "="
		if livello > 1 {
			sottolineatura = "-"
		}
		s.riga(strings.Repeat(sottolineatura, max(3, len([]rune(testo)))))
	}
	s.riga("")
}

// tabella scrive una tabella; le celle sono gia' state rese sicure con t.
func (s *scrittore) tabella(intestazione []string, allineaDestra map[int]bool, righe [][]string) {
	if s.md {
		s.riga("| " + strings.Join(intestazione, " | ") + " |")
		sep := make([]string, len(intestazione))
		for i := range sep {
			sep[i] = "---"
			if allineaDestra[i] {
				sep[i] = "---:"
			}
		}
		s.riga("|" + strings.Join(sep, "|") + "|")
		for _, r := range righe {
			s.riga("| " + strings.Join(r, " | ") + " |")
		}
		s.riga("")
		return
	}
	larghezze := make([]int, len(intestazione))
	for i, h := range intestazione {
		larghezze[i] = len([]rune(h))
	}
	for _, r := range righe {
		for i, c := range r {
			if n := len([]rune(c)); n > larghezze[i] {
				larghezze[i] = n
			}
		}
	}
	scrivi := func(celle []string) {
		parti := make([]string, len(celle))
		for i, c := range celle {
			pad := strings.Repeat(" ", larghezze[i]-len([]rune(c)))
			if allineaDestra[i] {
				parti[i] = pad + c
			} else {
				parti[i] = c + pad
			}
		}
		s.riga(strings.TrimRight(strings.Join(parti, "  "), " "))
	}
	scrivi(intestazione)
	trattini := make([]string, len(intestazione))
	for i := range trattini {
		trattini[i] = strings.Repeat("-", larghezze[i])
	}
	s.riga(strings.Join(trattini, "  "))
	for _, r := range righe {
		scrivi(r)
	}
	s.riga("")
}

func (s *scrittore) grassetto(v string) string {
	if s.md {
		return "**" + v + "**"
	}
	return v
}

func (s *scrittore) corsivo(v string) string {
	if s.md {
		return "_" + v + "_"
	}
	return v
}

func etichettaGravita(sev plugincontract.Severity) string {
	return strings.ToUpper(string(sev))
}

func servizio(v consegna.Voce) string {
	if v.Port == 0 {
		return ""
	}
	if v.Protocol != "" {
		return fmt.Sprintf("%s/%d", v.Protocol, v.Port)
	}
	return fmt.Sprintf("%d", v.Port)
}
