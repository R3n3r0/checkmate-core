package main

import (
	"net/http"

	"go-va-continous-scanner/plugincontract"
)

// Valuta applica il controllo a una risposta, tenendo conto della baseline.
// E' separata dalla rete per poterla provare da sola.
func Valuta(asset string, c Controllo, r *Risposta, b *Baseline) Esito {
	e := Esito{Controllo: c, Risposta: r, Stato: "not-found"}
	if c.Informa != nil {
		n := c.Informa(r)
		if n == nil {
			return e
		}
		e.Stato = "info"
		f := c.finding(asset, n.Gravita, n.Titolo, n.Dettaglio, n.Evidenza)
		if f.Normalize() {
			e.Finding = &f
		}
		return e
	}
	trovato, ev := c.Riconosci(r)
	if !trovato {
		return e
	}
	// La stessa firma sul percorso inesistente: il server risponde cosi' a
	// tutto, e la firma non prova nulla.
	rb := b.Get
	if c.Head {
		rb = b.Head
	}
	if rb != nil {
		if uguale, _ := c.Riconosci(rb); uguale {
			e.Stato = "inconclusive"
			e.Nota = "la stessa risposta arriva anche per un percorso inesistente"
			return e
		}
	}
	e.Stato = "exposed"
	gravita := c.Gravita
	if c.GravitaDa != nil {
		gravita = c.GravitaDa(ev)
	}
	ev["status"] = r.Status
	f := c.finding(asset, gravita, c.Titolo, c.Dettaglio, ev)
	if f.Normalize() {
		e.Finding = &f
	}
	return e
}

func (c Controllo) finding(asset string, sev plugincontract.Severity, titolo, dettaglio string, ev map[string]any) plugincontract.Finding {
	if ev == nil {
		ev = map[string]any{}
	}
	ev["method"] = http.MethodGet
	if c.Head {
		ev["method"] = http.MethodHead
	}
	return plugincontract.Finding{
		Asset: asset, Kind: kindEsposizione, Key: c.Percorso, Severity: sev,
		Title: titolo, Detail: dettaglio, Evidence: ev, References: c.Riferimenti,
	}
}
