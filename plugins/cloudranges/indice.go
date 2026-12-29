package cloudranges

import (
	"net/netip"
	"sort"
	"strings"
)

// ---------------------------------------------------------------------------
// Indice

// Indice risponde alla domanda "a quale cloud appartiene questo IP?".
type Indice struct {
	prefissi map[netip.Prefix][]Etichetta
	// bits4 e bits6 sono le lunghezze presenti, dalla piu' lunga.
	bits4, bits6 []int
	fonti        []Fonte
}

func nuovoIndice(elenchi []*elenco, fonti []Fonte) *Indice {
	idx := &Indice{prefissi: map[netip.Prefix][]Etichetta{}, fonti: fonti}
	visti4, visti6 := map[int]bool{}, map[int]bool{}
	for _, e := range elenchi {
		if e == nil {
			continue
		}
		for _, x := range e.intervalli {
			et := Etichetta{Provider: x.Provider, Servizio: x.Servizio, Regione: x.Regione, Prefisso: x.Prefisso.String()}
			if contieneEt(idx.prefissi[x.Prefisso], et) {
				continue
			}
			idx.prefissi[x.Prefisso] = append(idx.prefissi[x.Prefisso], et)
			if x.Prefisso.Addr().Is4() {
				visti4[x.Prefisso.Bits()] = true
			} else {
				visti6[x.Prefisso.Bits()] = true
			}
		}
	}
	idx.bits4, idx.bits6 = ordinaBits(visti4), ordinaBits(visti6)
	return idx
}

func contieneEt(l []Etichetta, e Etichetta) bool {
	for _, x := range l {
		if x == e {
			return true
		}
	}
	return false
}

func ordinaBits(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for b := range m {
		out = append(out, b)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(out)))
	return out
}

// Fonti ritorna la provenienza di ogni elenco, nell'ordine di Tutti.
func (i *Indice) Fonti() []Fonte { return append([]Fonte{}, i.fonti...) }

// Avvisi ritorna gli avvisi delle fonti (elenchi non aggiornati).
func (i *Indice) Avvisi() []string {
	var out []string
	for _, f := range i.fonti {
		if f.Avviso != "" {
			out = append(out, f.Avviso)
		}
	}
	return out
}

// Cerca ritorna le etichette dei prefissi che contengono ip, dal piu'
// specifico, senza doppioni, al massimo 20. Nessuna etichetta = l'IP non e'
// in nessun elenco caricato.
func (i *Indice) Cerca(ip netip.Addr) []Etichetta {
	if i == nil || !ip.IsValid() {
		return nil
	}
	ip = ip.Unmap().WithZone("")
	bits := i.bits6
	if ip.Is4() {
		bits = i.bits4
	}
	var out []Etichetta
	for _, b := range bits {
		p, err := ip.Prefix(b)
		if err != nil {
			continue
		}
		for _, e := range i.prefissi[p] {
			if len(out) >= maxEtichette {
				return out
			}
			out = append(out, e)
		}
	}
	return out
}

// CercaTesto e' Cerca su un IP in forma di testo; un valore che non e' un IP
// non ha etichette.
func (i *Indice) CercaTesto(s string) []Etichetta {
	ip, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(s), "[]"))
	if err != nil {
		return nil
	}
	return i.Cerca(ip)
}

// Provider ritorna il provider del prefisso piu' specifico che contiene ip,
// "" se nessuno.
func (i *Indice) Provider(ip netip.Addr) string {
	if e := i.Cerca(ip); len(e) > 0 {
		return e[0].Provider
	}
	return ""
}
