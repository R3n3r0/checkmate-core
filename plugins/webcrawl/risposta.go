package main

import (
	"net/url"

	"go-va-continous-scanner/plugins/httpresp"
)

// rispostaCatturata e' una risposta HTTP conservata per la porta responses:
// quanto basta a un plugin (per esempio detect) per analizzarla senza rifare
// la richiesta. Il tipo e' condiviso in plugins/httpresp.
type rispostaCatturata = httpresp.Risposta

// catturaRisposta conserva la risposta di una pagina visitata, se la porta
// responses e' accesa e c'e' ancora budget. Il corpo si tronca a
// maxCorpoRisposta; il totale ha un tetto, oltre il quale si smette di
// catturare e si avvisa una volta sola.
func (c *crawler) catturaRisposta(u *url.URL, r *risposta) {
	if !c.o.EmettiRisposte || r == nil || len(c.risposte) >= c.o.MaxRisposte {
		return
	}
	if c.byteRisposte >= maxTotaleRisposte {
		if !c.budgetRisposte {
			c.budgetRisposte = true
			c.avvisa("budget delle risposte (%d MiB) raggiunto: le pagine successive non vengono catturate", maxTotaleRisposte>>20)
		}
		return
	}
	corpo, troncata := r.Corpo, false
	if len(corpo) > maxCorpoRisposta {
		corpo, troncata = corpo[:maxCorpoRisposta], true
	}
	rc := rispostaCatturata{URL: u.String(), Status: r.Status, Tipo: r.Tipo, Corpo: string(corpo), Troncata: troncata}
	if len(r.Header) > 0 {
		rc.Header = map[string][]string(r.Header)
	}
	c.byteRisposte += len(corpo)
	c.risposte = append(c.risposte, rc)
}
