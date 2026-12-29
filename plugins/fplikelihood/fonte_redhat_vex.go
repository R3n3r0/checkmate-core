package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// LeggiVEXRedHat riduce un VEX di Red Hat a pacchetto → major → stato. In
// una major possono esserci piu' flussi (EUS, AUS, il principale) con
// versioni corrette diverse: si tengono tutte, e il confronto sceglie quella
// del flusso dell'host (vedi valuta.go).
func LeggiVEXRedHat(b []byte) (DatiCVE, error) {
	var v vexRedHat
	if err := json.Unmarshal(b, &v); err != nil {
		return DatiCVE{}, fmt.Errorf("VEX non leggibile")
	}
	cpe := map[string]string{}
	visitaRami(v.Albero.Rami, cpe, 0)
	type rel struct{ componente, piattaforma string }
	rels := map[string]rel{}
	for _, r := range v.Albero.Relazioni {
		rels[r.Nome.ID] = rel{r.Componente, r.Piattaf}
	}
	d := DatiCVE{Trovata: true, Letto: adesso().Unix(), Pacchetti: map[string]map[string]StatoPacchetto{}}
	type acc struct {
		fix                    []string
		na, aperto, indefinito bool
		nota                   string
	}
	accumuli := map[string]map[string]*acc{}
	prendi := func(id string) (*acc, string) {
		r, ok := rels[id]
		if !ok {
			// Forma senza relazione: "piattaforma:componente".
			i := strings.IndexByte(id, ':')
			if i <= 0 {
				return nil, ""
			}
			r = rel{componente: id[i+1:], piattaforma: id[:i]}
		}
		maj := maggioreRedHat(r.piattaforma, cpe[r.piattaforma])
		nome, evr := componenteRedHat(r.componente)
		if maj == "" || !regexNome.MatchString(nome) || len(nome) > maxCampoFonte {
			return nil, ""
		}
		if accumuli[nome] == nil {
			if len(accumuli) >= maxPacchettiCVE {
				return nil, ""
			}
			accumuli[nome] = map[string]*acc{}
		}
		a := accumuli[nome][maj]
		if a == nil {
			a = &acc{}
			accumuli[nome][maj] = a
		}
		return a, evr
	}
	for _, vu := range v.Vulnerabilita {
		for _, id := range vu.Stato.Corretti {
			if a, evr := prendi(id); a != nil {
				if evr != "" && len(a.fix) < maxFixPerStato && !contiene(a.fix, evr) {
					a.fix = append(a.fix, evr)
				}
			}
		}
		for _, id := range vu.Stato.Affetti {
			if a, _ := prendi(id); a != nil {
				a.aperto = true
			}
		}
		for _, id := range vu.Stato.NonAffetti {
			if a, _ := prendi(id); a != nil {
				a.na = true
			}
		}
		for _, id := range vu.Stato.InAnalisi {
			if a, _ := prendi(id); a != nil {
				a.indefinito = true
			}
		}
		for _, rm := range vu.Rimedi {
			if rm.Categoria != "no_fix_planned" && rm.Categoria != "none_available" {
				continue
			}
			for _, id := range rm.Prodotti {
				if a, _ := prendi(id); a != nil && a.nota == "" {
					a.nota = rm.Categoria
				}
			}
		}
	}
	for nome, perMaj := range accumuli {
		out := map[string]StatoPacchetto{}
		for maj, a := range perMaj {
			s := StatoPacchetto{Nota: a.nota}
			switch {
			case len(a.fix) > 0:
				sort.Strings(a.fix)
				s.Stato, s.Fix = statoCorretto, a.fix
			case a.aperto:
				s.Stato = statoAperto
			case a.indefinito:
				s.Stato = statoIndefinito
			case a.na:
				s.Stato = statoNonAffetto
			default:
				continue
			}
			out[maj] = s
		}
		if len(out) > 0 {
			d.Pacchetti[nome] = out
		}
	}
	return d, nil
}
