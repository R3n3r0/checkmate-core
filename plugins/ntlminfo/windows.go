package ntlminfo

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/eol"
)

// Prodotti di endoflife.date che descrivono le release di Windows.
var ProdottiWindows = []string{"windows", "windows-server"}

// Candidato e' una release di Windows compatibile con una build: la stessa
// build e' spesso di piu' release (Windows 10 1809 e Server 2019 sono
// entrambe 10.0.17763, con canali e date di fine supporto diversi).
type Candidato struct {
	Prodotto string    `json:"product"`
	Ciclo    eol.Ciclo `json:"cycle"`
	Esito    eol.Esito `json:"status"`
}

// Release e' la valutazione di una build contro le release note.
type Release struct {
	Build      string      `json:"build"`
	Candidati  []Candidato `json:"candidates"`
	Etichetta  string      `json:"label"`
	Origine    string      `json:"origin"`
	Avvisi     []string    `json:"warnings,omitempty"`
	TuttiFuori bool        `json:"all_eol"`
	// SoloEstesa: tutte le release sono fuori supporto ordinario, ma almeno
	// una ha ancora il supporto esteso a pagamento (ESU).
	SoloEstesa bool `json:"extended_only,omitempty"`
	// GiorniOltre e' il minimo, fra i candidati, dei giorni passati dalla
	// fine del supporto: la stima piu' prudente.
	GiorniOltre int `json:"days_past_eol"`
}

// FuoriSupporto dice se la build e' fuori supporto con certezza: almeno un
// candidato e tutti scaduti. Basta un candidato ancora supportato (una LTSC
// con la stessa build di un canale semestrale scaduto) per non concludere:
// dal CHALLENGE non si distingue l'edizione.
func (r Release) FuoriSupporto() bool { return len(r.Candidati) > 0 && r.TuttiFuori }

// LeggiWindows legge le schede di windows e windows-server: dalla rete via
// netguard con la cache di eol (online true), altrimenti dalla tabella
// embedded. Se la rete non risponde in tempo si ripiega sulla tabella, con un
// avviso: chi chiama non deve restare senza dati per un endoflife.date lento.
func LeggiWindows(ctx context.Context, online bool, attesa time.Duration) ([]*eol.Prodotto, []string, error) {
	var out []*eol.Prodotto
	var avvisi []string
	for _, slug := range ProdottiWindows {
		var p *eol.Prodotto
		var err error
		if online {
			c, cancel := context.WithTimeout(ctx, attesa)
			p, err = eol.Leggi(c, slug, 0)
			cancel()
			if err != nil && ctx.Err() == nil {
				avvisi = append(avvisi, fmt.Sprintf("endoflife.date non disponibile per %s (%v): uso la tabella embedded", slug, err))
				p, err = eol.LeggiSnapshot(slug)
			}
		} else {
			p, err = eol.LeggiSnapshot(slug)
		}
		if err != nil {
			return nil, avvisi, fmt.Errorf("dati EOL di %s non disponibili: %w", slug, err)
		}
		if p.Avviso != "" {
			avvisi = append(avvisi, p.Avviso)
		}
		out = append(out, p)
	}
	return out, avvisi, nil
}

// ValutaWindows trova le release con la build di v (il campo latest dei
// cicli, "10.0.19045") e ne calcola lo stato. Le build 0 e quelle che non
// corrispondono a nessun ciclo non hanno candidati: Samba, per esempio,
// annuncia 6.1 build 0.
func ValutaWindows(prodotti []*eol.Prodotto, v Versione, ora time.Time) Release {
	r := Release{Build: v.String(), TuttiFuori: true}
	if v.Build == 0 {
		r.TuttiFuori = false
		return r
	}
	build := v.String()
	var etichette, origini []string
	r.GiorniOltre = -1
	estesa := false
	for _, p := range prodotti {
		if p == nil {
			continue
		}
		if !contiene(origini, p.Origine) {
			origini = append(origini, p.Origine)
		}
		for _, c := range p.Cicli {
			u := strings.TrimSpace(c.Ultima)
			if u != build && !strings.HasPrefix(u, build+".") {
				continue
			}
			e := eol.ValutaCiclo(p.Slug, c, ora)
			r.Candidati = append(r.Candidati, Candidato{Prodotto: p.Slug, Ciclo: c, Esito: e})
			etichette = append(etichette, nomeRelease(p.Slug, c))
			if !e.FuoriSupporto {
				r.TuttiFuori = false
			}
			if e.SoloEstesa {
				estesa = true
			}
			if r.GiorniOltre < 0 || e.GiorniOltre < r.GiorniOltre {
				r.GiorniOltre = e.GiorniOltre
			}
		}
	}
	if len(r.Candidati) == 0 {
		r.TuttiFuori = false
		r.GiorniOltre = 0
	}
	r.SoloEstesa = r.TuttiFuori && estesa
	r.Etichetta = strings.Join(etichette, " / ")
	r.Origine = strings.Join(origini, ",")
	return r
}

// nomeRelease: "Windows 10 22H2", "Windows Server 2019 (LTSC)".
func nomeRelease(slug string, c eol.Ciclo) string {
	e := c.Etichetta
	if e == "" {
		e = c.Nome
	}
	if slug == "windows" && !strings.HasPrefix(e, "Windows") {
		return "Windows " + e
	}
	return e
}

func contiene(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
