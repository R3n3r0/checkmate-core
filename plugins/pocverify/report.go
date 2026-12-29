package main

// Riepilogo in Markdown delle verifiche e piccoli aiuti condivisi per il testo
// della PoC.

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

// pocTesto è l'impatto e i passi della PoC come testo per l'operatore.
func pocTesto(s Scelta) string {
	var b strings.Builder
	if s.Impatto != "" {
		b.WriteString("Impatto: " + s.Impatto)
	}
	if s.Passi != "" {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString("Passi: " + s.Passi)
	}
	return b.String()
}

func etichettaControllo(c string) string {
	if c == "" {
		return "n/d"
	}
	return findingkit.Tronca(c, 40)
}

// testoReport è il riepilogo in Markdown delle verifiche.
func testoReport(finding []plugincontract.Finding, scelte []Scelta, esiti []Esito, provider, modello, errore string, omessi int) string {
	var b strings.Builder
	b.WriteString("# Verifiche PoC (non distruttive)\n\n")
	if provider != providerOffline && errore == "" {
		fmt.Fprintf(&b, "_Controlli suggeriti da un modello (%s, %s) ed eseguiti dal plugin. L'esito è deterministico; le gravità restano quelle degli scanner._\n\n", provider, modello)
	}
	if errore != "" {
		fmt.Fprintf(&b, "_Provider non disponibile (%s): controlli scelti in modo deterministico._\n\n", findingkit.Tronca(errore, 200))
	}
	if provider == providerOffline {
		b.WriteString("_Nessun modello: controlli scelti in modo deterministico dal tipo di finding._\n\n")
	}

	confermati := 0
	for _, e := range esiti {
		if e.Confermato {
			confermati++
		}
	}
	fmt.Fprintf(&b, "Verificati %d finding: **%d confermati**, %d non confermati.\n", len(finding), confermati, len(finding)-confermati)
	if omessi > 0 {
		fmt.Fprintf(&b, "\n_%d finding oltre il tetto max_verifiche non sono stati verificati._\n", omessi)
	}

	if len(finding) > 0 {
		b.WriteString("\n## Esiti\n\n")
		for i, f := range finding {
			e := esiti[i]
			segno := "·"
			if e.Confermato {
				segno = "●"
			}
			fmt.Fprintf(&b, "- %s [%s] %s — controllo `%s`, esito **%s**", segno, f.Severity, findingkit.Tronca(f.Title, 120), etichettaControllo(e.Controllo), e.Esito)
			if e.Bersaglio != "" {
				fmt.Fprintf(&b, " (%s)", findingkit.Tronca(e.Bersaglio, 120))
			}
			if e.Motivo != "" {
				fmt.Fprintf(&b, "\n  - %s", findingkit.Tronca(e.Motivo, 200))
			}
			if scelte[i].Impatto != "" {
				fmt.Fprintf(&b, "\n  - impatto: %s", findingkit.Tronca(scelte[i].Impatto, 300))
			}
			b.WriteString("\n")
		}
	}
	return b.String()
}
