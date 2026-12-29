package main

import (
	"context"
	"errors"

	"go-va-continous-scanner/plugins/eol"
)

// valutaEOL interroga la libreria eol per le tecnologie con versione.
func (a *analisi) valutaEOL(ctx context.Context) {
	a.eolEsiti = map[string]map[string]any{}
	if !a.o.EOL {
		return
	}
	for _, t := range a.tecnol {
		if t.EOL == "" || t.Versione == "" {
			continue
		}
		var p *eol.Prodotto
		var err error
		if a.o.EOLOffline {
			p, err = eol.LeggiSnapshot(t.EOL)
		} else {
			p, err = eol.Leggi(ctx, t.EOL, a.o.EOLTTL)
		}
		if err != nil {
			if errors.Is(err, eol.ErrSconosciuto) || a.o.EOLOffline {
				// Esito stabile da un run all'altro: non c'e' nulla da
				// risolvere per errore.
				a.avvisa("EOL di %s: %s", t.Etichetta, err)
				continue
			}
			a.eolCompleto = false
			a.avvisa("EOL di %s non verificata: %s", t.Etichetta, err)
			continue
		}
		if p.Avviso != "" {
			a.avvisa("%s", p.Avviso)
		}
		e, ok := p.Valuta(t.Versione, adesso())
		if !ok {
			a.avvisa("EOL di %s: la versione %s non corrisponde a nessun ciclo di %s", t.Etichetta, t.Versione, p.Slug)
			continue
		}
		a.eolEsiti[t.Nome] = map[string]any{
			"product": p.Slug, "cycle": e.Ciclo.Nome, "eol": e.FuoriSupporto, "eol_date": e.Ciclo.FineSupporto,
			"days_past_eol": e.GiorniOltre, "extended_only": e.SoloEstesa, "latest": e.Ciclo.Ultima, "origin": p.Origine,
		}
	}
}
