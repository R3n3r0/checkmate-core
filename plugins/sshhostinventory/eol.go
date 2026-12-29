package main

import (
	"context"
	"fmt"

	"go-va-continous-scanner/plugins/eol"
)

// slugEOL traduce l'ID di os-release nello slug di endoflife.date. Solo l'ID,
// mai ID_LIKE: una derivata (Linux Mint, Pop!_OS) ha cicli suoi, e
// valutarla con quelli di Ubuntu darebbe un esito sbagliato.
var slugEOL = map[string]string{
	"debian":        "debian",
	"ubuntu":        "ubuntu",
	"rhel":          "rhel",
	"centos":        "centos",
	"rocky":         "rocky-linux",
	"almalinux":     "almalinux",
	"ol":            "oracle-linux",
	"amzn":          "amazon-linux",
	"fedora":        "fedora",
	"alpine":        "alpine-linux",
	"sles":          "sles",
	"opensuse-leap": "opensuse",
}

// EsitoEOL e' lo stato di supporto della release.
type EsitoEOL struct {
	Slug    string
	Esito   eol.Esito
	Origine string
}

// valutaEOL cerca la release su endoflife.date (online, con la tabella
// embedded se la fonte non risponde in tempo) o nella sola tabella embedded.
// Una release che la fonte non conosce resta senza esito, ed e' stabile da
// un run all'altro: non blocca i finding. Una fonte illeggibile si'.
func valutaEOL(ctx context.Context, inv *Inventario, online bool) {
	s := inv.Sistema
	if s == nil {
		inv.ErroreEOL = "release sconosciuta"
		return
	}
	slug, ok := slugEOL[s.ID]
	if !ok {
		inv.EOLNA = "distribuzione " + s.ID + " non coperta da endoflife.date nel plugin"
		return
	}
	if s.Versione == "" {
		inv.EOLNA = "os-release senza VERSION_ID (release a rilascio continuo?)"
		return
	}
	var p *eol.Prodotto
	var err error
	if online {
		c, cancel := context.WithTimeout(ctx, attesaEOL)
		p, err = eol.Leggi(c, slug, 0)
		cancel()
		if err != nil && ctx.Err() == nil {
			inv.Avvisi = append(inv.Avvisi, fmt.Sprintf("endoflife.date non disponibile per %s (%v): uso la tabella embedded", slug, err))
			p, err = eol.LeggiSnapshot(slug)
		}
	} else {
		p, err = eol.LeggiSnapshot(slug)
	}
	if err != nil {
		inv.ErroreEOL = fmt.Sprintf("dati EOL di %s non disponibili: %v", slug, err)
		return
	}
	if p.Avviso != "" {
		inv.Avvisi = append(inv.Avvisi, p.Avviso)
	}
	e, ok := p.Valuta(s.Versione, adesso())
	if !ok {
		inv.EOLNA = "la versione " + s.Versione + " non corrisponde a nessun ciclo di " + slug
		return
	}
	inv.EOL = &EsitoEOL{Slug: p.Slug, Esito: e, Origine: p.Origine}
}
