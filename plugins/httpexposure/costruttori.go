package main

import "go-va-continous-scanner/plugincontract"

var indiceCatalogo = func() map[string]int {
	m := map[string]int{}
	for i, c := range Catalogo {
		m[c.Percorso] = i
	}
	return m
}()

func percorsiCatalogo() []string {
	out := make([]string, len(Catalogo))
	for i, c := range Catalogo {
		out[i] = c.Percorso
	}
	return out
}

func backup(percorso, titolo string, testoAmmesso bool, tipi ...string) Controllo {
	return Controllo{
		Percorso: percorso, Head: true, Gravita: plugincontract.SeverityHigh,
		Titolo:    titolo,
		Dettaglio: "Un backup o un dump nella document root e' scaricabile da chiunque e contiene dati e spesso credenziali. Verificato con HEAD (status, tipo e dimensione), senza scaricarlo. Toglierlo dal sito.",
		Riconosci: binario(testoAmmesso, tipi...),
	}
}

func specifica(percorso string) Controllo {
	return Controllo{
		Percorso: percorso, Gravita: plugincontract.SeverityLow,
		Titolo:    "Specifica OpenAPI/Swagger pubblica (" + percorso + ")",
		Dettaglio: "La specifica elenca tutti gli endpoint dell'API, anche quelli non documentati altrove. Va bene per un'API pubblica; per un'API interna limitarne l'accesso.",
		Riconosci: riconosciSpecifica,
	}
}
