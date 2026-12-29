package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"go-va-continous-scanner/plugins/consegna"
)

func sommario(v consegna.Voce) string {
	s := fmt.Sprintf("[checkmate] %s %s (%s)", strings.ToUpper(string(v.Severity)), v.Title, v.Asset)
	return consegna.Tronca(consegna.Pulisci(s), maxSommario)
}

// md rende un campo non fidato testo letterale in Markdown, senza menzioni
// ne' riferimenti a issue.
func md(s string) string { return consegna.NeutralizzaMenzioni(consegna.EscapeMarkdown(s)) }

// corpo e' la descrizione dell'issue in Markdown. Ogni campo del finding e'
// non fidato: passa dall'escape, l'evidenza va in un blocco di codice
// recintato che il contenuto non puo' chiudere, e i riferimenti diventano
// link solo se sono URL http(s) pulite.
func corpo(v consegna.Voce) string {
	var b strings.Builder
	b.WriteString(marcatore(v.Impronta) + "\n\n")
	riga := func(etichetta, valore string) {
		b.WriteString("**" + etichetta + ":** " + md(valore) + "  \n")
	}
	riga("Asset", v.Asset)
	riga("Gravità", strings.ToUpper(string(v.Severity)))
	riga("Tipo", v.Kind+" / "+v.Key)
	if v.Port > 0 {
		s := fmt.Sprint(v.Port)
		if v.Protocol != "" {
			s = v.Protocol + "/" + s
		}
		riga("Servizio", s)
	}
	if d := consegna.Tronca(consegna.PulisciMultiriga(v.Detail), maxDettaglio); d != "" {
		b.WriteString("\n### Dettaglio\n\n" + consegna.NeutralizzaMenzioni(consegna.EscapeMarkdownBlocco(d)) + "\n")
	}
	if len(v.Evidence) > 0 {
		if e, err := json.MarshalIndent(v.Evidence, "", "  "); err == nil {
			b.WriteString("\n### Evidenza\n\n" + consegna.CodiceRecintato(consegna.Tronca(string(e), maxEvidenza), "json") + "\n")
		}
	}
	if len(v.References) > 0 {
		b.WriteString("\n### Riferimenti\n\n")
		for _, r := range v.References {
			if consegna.LinkSicuro(r) {
				b.WriteString("- <" + r + ">\n")
			} else {
				b.WriteString("- " + md(r) + "\n")
			}
		}
	}
	b.WriteString("\n---\n\nImpronta: `" + v.Impronta + "`  \n")
	b.WriteString("_Generato da checkmate. I run successivi aggiornano questo issue invece di aprirne un altro; la chiusura resta manuale._\n")
	return b.String()
}
