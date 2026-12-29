package exposuregraph

// La ricerca dei percorsi: visita in ampiezza per entry point sugli stati
// (entità, compromessa), limitata a max_depth archi.

import (
	"context"
	"sort"

	"go-va-continous-scanner/plugincontract"
)

// percorso è un percorso trovato: i nodi dall'entry point al bersaglio, gli
// archi fra l'uno e l'altro e, per ogni nodo, se era compromesso.
type percorso struct {
	nodi        []*nodo
	archi       []arco
	compromesso []bool
	// abilitanti sono le debolezze che il percorso usa: quelle dei nodi
	// compromessi per una debolezza e da cui il percorso prosegue con un
	// arco di controllo, o del bersaglio.
	abilitanti []*voce
	sev        plugincontract.Severity
}

func (p percorso) entry() *nodo     { return p.nodi[0] }
func (p percorso) bersaglio() *nodo { return p.nodi[len(p.nodi)-1] }
func (p percorso) chiave() string   { return p.entry().id + "/" + p.bersaglio().id }

type esitoRicerca struct {
	percorsi []percorso
	troncato bool
	scaduto  bool
	entry    int
	bersagli int
}

type stato struct {
	id   string
	comp bool
}

type passo struct {
	prev  stato
	arco  arco
	prof  int
	primo bool
}

// cerca trova, per ogni entry point, il percorso più corto verso ogni
// bersaglio che riesce a compromettere.
func cerca(ctx context.Context, g *grafo, imp impostazioni) esitoRicerca {
	var es esitoRicerca
	entry := []*nodo{}
	for _, n := range g.nodi {
		if n.entry {
			entry = append(entry, n)
		}
		if n.bersaglio {
			es.bersagli++
		}
	}
	sort.Slice(entry, func(i, j int) bool { return entry[i].id < entry[j].id })
	es.entry = len(entry)
	if es.bersagli == 0 {
		return es
	}
	// compIniziale: compromesso appena raggiunto dall'internet. Un arco di
	// controllo da internet (un bucket pubblico) basta da solo.
	compIniziale := map[string]bool{}
	for _, e := range g.uscenti[g.radice] {
		if e.pivot || len(g.nodi[e.a].deboli) > 0 {
			compIniziale[e.a] = true
		}
	}
	visite := 0
	for _, e := range entry {
		inizio := stato{e.id, compIniziale[e.id]}
		visti := map[stato]passo{inizio: {primo: true}}
		coda := []stato{inizio}
		trovati := map[string]bool{}
		registra := func(s stato) bool {
			p := ricostruisci(g, visti, s)
			// Un percorso che attraversa un altro entry point, senza
			// arrivarci più forte di come ci si arriva dall'internet, lascia
			// il posto a quello che parte da lì.
			for i := 1; i < len(p.nodi)-1; i++ {
				if p.nodi[i].entry && (!p.compromesso[i] || compIniziale[p.nodi[i].id]) {
					return true
				}
			}
			chiudi(&p)
			if len(es.percorsi) >= imp.maxPercorsi {
				es.troncato = true
				return false
			}
			es.percorsi = append(es.percorsi, p)
			return true
		}
		if e.bersaglio && inizio.comp {
			trovati[e.id] = true
			if !registra(inizio) {
				return es
			}
		}
		for len(coda) > 0 {
			visite++
			if visite%1024 == 0 && ctx.Err() != nil {
				es.scaduto = true
				return es
			}
			u := coda[0]
			coda = coda[1:]
			pu := visti[u]
			if pu.prof >= imp.profondita {
				continue
			}
			for _, a := range g.uscenti[u.id] {
				if a.a == g.radice || (a.pivot && !u.comp) {
					continue
				}
				v := stato{a.a, a.pivot || len(g.nodi[a.a].deboli) > 0}
				if _, ok := visti[v]; ok {
					continue
				}
				// Compromesso domina raggiunto: chi c'è già arrivato
				// compromesso non ha bisogno di arrivarci di nuovo.
				if !v.comp {
					if _, ok := visti[stato{v.id, true}]; ok {
						continue
					}
				}
				visti[v] = passo{prev: u, arco: a, prof: pu.prof + 1}
				coda = append(coda, v)
				if v.comp && g.nodi[v.id].bersaglio && !trovati[v.id] {
					trovati[v.id] = true
					if !registra(v) {
						return es
					}
				}
			}
		}
	}
	return es
}

// ricostruisce il percorso che porta allo stato s.
func ricostruisci(g *grafo, visti map[stato]passo, s stato) percorso {
	var p percorso
	for {
		ps := visti[s]
		p.nodi = append(p.nodi, g.nodi[s.id])
		p.compromesso = append(p.compromesso, s.comp)
		if ps.primo {
			break
		}
		p.archi = append(p.archi, ps.arco)
		s = ps.prev
	}
	for i, j := 0, len(p.nodi)-1; i < j; i, j = i+1, j-1 {
		p.nodi[i], p.nodi[j] = p.nodi[j], p.nodi[i]
		p.compromesso[i], p.compromesso[j] = p.compromesso[j], p.compromesso[i]
	}
	for i, j := 0, len(p.archi)-1; i < j; i, j = i+1, j-1 {
		p.archi[i], p.archi[j] = p.archi[j], p.archi[i]
	}
	return p
}
