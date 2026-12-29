package evidencepack

import (
	"fmt"
	"sort"
)

// statoControllo è una riga di controlli.csv.
type statoControllo struct {
	ID, Titolo, Stato, Fonte, Gravita string
	Finding, Asset                    int
	// InDiscussione: il controllo è messo in discussione da finding aperti.
	InDiscussione bool
}

// statoControlli compone le righe di controlli.csv: il catalogo del
// framework, più i controlli che l'ingresso o lo storico nominano e il
// catalogo non ha ancora.
func statoControlli(d *dati) []statoControllo {
	fonteFinding, sorgente := "", map[string]*controlloIngresso(nil)
	switch {
	case d.ingresso != nil:
		fonteFinding, sorgente = "compliance-map (run corrente)", d.ingresso.Controlli
	case d.complianceVisti:
		fonteFinding, sorgente = "storico (finding compliance aperti)", d.storicoCompliance
	default:
		d.avvisi = append(d.avvisi, "nessuna mappatura dei finding sul framework: collega compliance-map all'ingresso compliance, o eseguilo in un workflow del perimetro. Controlli basati sui finding non valutati")
	}
	run, riusciti := 0, 0
	for _, r := range d.run {
		run += r.Totali
		riusciti += r.Riusciti
	}
	var out []statoControllo
	noti := map[string]bool{}
	for _, v := range d.framework.Controls {
		noti[v.ID] = true
		s := statoControllo{ID: v.ID, Titolo: v.Titolo}
		switch v.Evidenza {
		case evidenzaRun:
			s.Fonte = "run del periodo"
			if riusciti > 0 {
				s.Stato = fmt.Sprintf("evidenza: %d run riusciti su %d nel periodo", riusciti, run)
			} else {
				s.Stato = "nessun run riuscito nel periodo"
				s.InDiscussione = true
			}
		case evidenzaSLA:
			s.Fonte = "aderenza SLA"
			ritardo := 0
			for _, g := range d.sla {
				ritardo += g.InRitardo
			}
			if pct, ok := aderenza(d.sla); ok {
				s.Stato = fmt.Sprintf("aderenza SLA %.1f%%, %d aperti in ritardo", pct, ritardo)
			} else {
				s.Stato = fmt.Sprintf("nessun risolto con scadenza nel periodo, %d aperti in ritardo", ritardo)
			}
			s.InDiscussione = ritardo > 0
		default:
			s.Fonte = fonteFinding
			switch c := sorgente[v.ID]; {
			case sorgente == nil:
				s.Stato = "non valutato"
			case c != nil:
				s.Stato, s.InDiscussione = "in discussione", true
				s.Finding, s.Asset, s.Gravita = c.Finding, c.Asset, c.Gravita
			default:
				s.Stato = "nessun finding aperto mappato"
			}
		}
		out = append(out, s)
	}
	extra := make([]string, 0)
	for id := range sorgente {
		if !noti[id] {
			extra = append(extra, id)
		}
	}
	sort.Strings(extra)
	for _, id := range extra {
		c := sorgente[id]
		out = append(out, statoControllo{ID: id, Titolo: c.Titolo, Stato: "in discussione", Fonte: fonteFinding,
			Finding: c.Finding, Asset: c.Asset, Gravita: c.Gravita, InDiscussione: true})
	}
	return out
}

// copertura conta gli host dell'inventario con finding visti nel periodo.
func (d *dati) copertura() (coperti, totale, fuori int) {
	inv := map[string]bool{}
	for _, h := range d.inventario {
		inv[h] = true
		if _, ok := d.visti[h]; ok {
			coperti++
		}
	}
	for h := range d.visti {
		if !inv[h] {
			fuori++
		}
	}
	return coperti, len(d.inventario), fuori
}
