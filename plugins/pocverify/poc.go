package main

// L'oggetto testuale della porta "poc", pensato per ai-report o notify.

import (
	"go-va-continous-scanner/plugincontract"
)

// oggettoPoc è l'oggetto testuale della porta "poc", pensato per ai-report o
// notify: una voce per verifica e un riepilogo.
func oggettoPoc(finding []plugincontract.Finding, scelte []Scelta, esiti []Esito, provider, modello, errore string, omessi int) map[string]any {
	voci := make([]map[string]any, 0, len(finding))
	confermati := 0
	for i, f := range finding {
		if esiti[i].Confermato {
			confermati++
		}
		voce := map[string]any{
			// asset+kind+key: l'impronta con cui ai-report aggancia la prova
			// al finding d'origine (plugins/aireport/kpi.go, provaDaOggetto).
			"asset":      f.Asset,
			"kind":       f.Kind,
			"key":        f.Key,
			"origine":    f.Title,
			"controllo":  esiti[i].Controllo,
			"esito":      esiti[i].Esito,
			"confermato": esiti[i].Confermato,
			"bersaglio":  esiti[i].Bersaglio,
			"impatto":    scelte[i].Impatto,
			"passi":      scelte[i].Passi,
			"prova":      esiti[i].Prova,
		}
		// Solo per una verifica eseguita l'esito confermato/smentito è
		// significativo: lo diamo nel campo booleano "confirmed" che
		// ai-report (esitoProva) riconosce. Una verifica non eseguita non è
		// né confermata né smentita: niente booleano, così resta "ignota".
		if esiti[i].Eseguito {
			voce["confirmed"] = esiti[i].Confermato
		}
		voci = append(voci, voce)
	}
	out := map[string]any{
		"verifiche":  voci,
		"totale":     len(finding),
		"confermati": confermati,
		"provider":   provider,
		"omessi":     omessi,
	}
	if modello != "" && errore == "" && provider != providerOffline {
		out["model"] = modello
	}
	if errore != "" {
		out["error"] = errore
		out["fallback"] = providerOffline
	}
	return out
}
