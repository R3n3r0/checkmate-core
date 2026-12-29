package eol

import (
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Versioni

// CicloPer ritorna il ciclo a cui appartiene versione: quello con il nome
// uguale, o il piu' lungo il cui nome e' un prefisso della versione seguito
// da "." o "-". Maiuscole e un "v" iniziale sono ignorati.
func (p *Prodotto) CicloPer(versione string) (Ciclo, bool) {
	v := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(versione)), "v")
	if v == "" || p == nil {
		return Ciclo{}, false
	}
	migliore, trovato := Ciclo{}, false
	for _, c := range p.Cicli {
		n := strings.ToLower(c.Nome)
		ok := v == n || strings.HasPrefix(v, n) && len(v) > len(n) && (v[len(n)] == '.' || v[len(n)] == '-')
		if ok && (!trovato || len(n) > len(migliore.Nome)) {
			migliore, trovato = c, true
		}
	}
	return migliore, trovato
}

// Valuta dice se versione e' fuori supporto al momento ora.
func (p *Prodotto) Valuta(versione string, ora time.Time) (Esito, bool) {
	c, ok := p.CicloPer(versione)
	if !ok {
		return Esito{}, false
	}
	return ValutaCiclo(p.Slug, c, ora), true
}

// ValutaCiclo calcola l'esito di un ciclo noto.
func ValutaCiclo(prodotto string, c Ciclo, ora time.Time) Esito {
	e := Esito{Prodotto: prodotto, Ciclo: c, FuoriSupporto: c.Scaduto}
	oggi := ora.UTC().Truncate(24 * time.Hour)
	if c.FineSupporto != "" {
		fine, _ := time.Parse("2006-01-02", c.FineSupporto)
		e.FuoriSupporto = !oggi.Before(fine)
		if e.FuoriSupporto {
			e.GiorniOltre = int(oggi.Sub(fine).Hours() / 24)
		}
	}
	if e.FuoriSupporto && c.FineEstesa != "" {
		fine, _ := time.Parse("2006-01-02", c.FineEstesa)
		e.SoloEstesa = oggi.Before(fine)
	}
	return e
}
