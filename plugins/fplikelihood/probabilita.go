package main

import "math"

// probabilita stima la probabilita' che il finding sia un falso positivo. Non
// e' una statistica: e' una scala fissa e documentata, che parte dalla
// forza dell'esito e scende per ogni passaggio dedotto invece che osservato.
func probabilita(v *Valutazione) float64 {
	c := v.Contesto
	var p float64
	switch v.Esito {
	case esitoAffetto:
		return 0.05
	case esitoNonAffetto:
		p = 0.95
		if c.OriginePacchetto == "product" {
			// Il pacchetto viene dal nome del prodotto, non da un inventario.
			p -= 0.1
		}
	case esitoCorretto:
		p = 0.9
		if c.OrigineVersione == origineBanner {
			// Il banner si puo' cambiare e non dice se il processo in
			// esecuzione e' quello aggiornato.
			p = 0.75
		}
	default:
		return -1
	}
	// Con la versione dal banner la riduzione e' gia' fatta: release ed
	// epoca mancanti vengono dallo stesso banner.
	daBanner := c.OrigineVersione == origineBanner
	if !daBanner && (c.OrigineDistro == origineBanner || c.OrigineDistro == origineVersioneRPM) {
		p -= 0.05
	}
	if c.Distro.Ricostruzione != "" {
		// Rocky e AlmaLinux ricompilano RHEL: i dati sono quelli di Red Hat.
		p -= 0.05
	}
	for _, e := range v.PerCVE {
		if e.epocaEreditata && !daBanner {
			p -= 0.05
			break
		}
	}
	return math.Round(math.Max(0.05, math.Min(0.99, p))*100) / 100
}

func confidenza(p float64) string {
	switch {
	case p < 0:
		return ""
	case p >= 0.85:
		return "alta"
	case p >= 0.7:
		return "media"
	}
	return "bassa"
}
