package conoscenza

import (
	"context"
	"sort"

	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/services/relazioni"
)

// grafoRelazioni è l'adattatore a grafo di default: soddisfa Grafo leggendo le
// relazioni materializzate da services/relazioni (read-only), già alimentate da
// services/flow a fine run e già partizionate per team (relazioni.LeggiPer). È
// un'estensione pulita: non scrive nulla di nuovo e non tocca relazioni/
// exposuregraph.
type grafoRelazioni struct {
	store *relazioni.Store
	// tetto è il numero massimo di relazioni lette per costruire il grafo di una
	// richiesta.
	tetto int
}

// tettoRelazioniDefault limita quante relazioni si leggono per una visita.
const tettoRelazioniDefault = 50000

// NuovoGrafoRelazioni costruisce l'adattatore a grafo sopra lo store delle
// relazioni.
func NuovoGrafoRelazioni(store *relazioni.Store) Grafo {
	return &grafoRelazioni{store: store, tetto: tettoRelazioniDefault}
}

// Ingerisci è un no-op documentato per l'adattatore di default: le relazioni
// sono già materializzate da services/flow → relazioni.Store.Registra nel punto
// in cui il run le emette. Il metodo esiste perché un backend a grafo esterno
// (graph-DB) possa ricevere le scritture dalla stessa interfaccia, senza
// toccare i chiamanti.
func (g *grafoRelazioni) Ingerisci(context.Context, RelazioniDiIngresso) error { return nil }

// Vicini torna le entità adiacenti all'entità data (impronta): le destinazioni
// degli archi che partono da entita, filtrate per tipo se dato. Legge solo le
// relazioni che acc vede.
func (g *grafoRelazioni) Vicini(ctx context.Context, acc Perimetro, entita, tipo string) ([]Vicino, error) {
	rel, err := g.leggi(ctx, acc)
	if err != nil {
		return nil, err
	}
	visti := map[string]bool{}
	var out []Vicino
	for _, r := range rel {
		if r.Src != entita || (tipo != "" && r.Tipo != tipo) {
			continue
		}
		chiave := r.Dst + "\x00" + r.Tipo
		if visti[chiave] {
			continue
		}
		visti[chiave] = true
		out = append(out, Vicino{Entita: r.Dst, Label: r.DstLabel, Kind: r.DstKind, Tipo: r.Tipo})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Entita != out[j].Entita {
			return out[i].Entita < out[j].Entita
		}
		return out[i].Tipo < out[j].Tipo
	})
	return out, nil
}

// Percorsi torna i percorsi da→a trovati con una visita in ampiezza sugli archi
// orientati delle relazioni, entro maxProfondita archi. Con maxProfondita <= 0
// vale un valore prudente. La visita è deterministica: a parità di profondità i
// vicini si esplorano per impronta crescente, e si torna il primo percorso (il
// più corto) verso a.
func (g *grafoRelazioni) Percorsi(ctx context.Context, acc Perimetro, da, a string, maxProfondita int) ([]Percorso, error) {
	if maxProfondita <= 0 {
		maxProfondita = profonditaDefault
	}
	rel, err := g.leggi(ctx, acc)
	if err != nil {
		return nil, err
	}
	if da == a {
		return []Percorso{{Nodi: []string{da}}}, nil
	}
	// Adiacenze orientate, destinazioni ordinate per determinismo.
	adj := map[string][]string{}
	for _, r := range rel {
		adj[r.Src] = append(adj[r.Src], r.Dst)
	}
	for k := range adj {
		sort.Strings(adj[k])
	}
	// BFS: il primo arrivo ad a è il percorso più corto.
	prev := map[string]string{da: ""}
	coda := []struct {
		id   string
		prof int
	}{{da, 0}}
	for len(coda) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		u := coda[0]
		coda = coda[1:]
		if u.prof >= maxProfondita {
			continue
		}
		for _, v := range adj[u.id] {
			if _, visto := prev[v]; visto {
				continue
			}
			prev[v] = u.id
			if v == a {
				return []Percorso{{Nodi: ricostruisciPercorso(prev, da, a)}}, nil
			}
			coda = append(coda, struct {
				id   string
				prof int
			}{v, u.prof + 1})
		}
	}
	return nil, nil
}

// profonditaDefault è la profondità massima di una ricerca di percorsi quando
// il chiamante non la fissa.
const profonditaDefault = 8

// ricostruisciPercorso risale la catena prev da a fino a da e la rovescia.
func ricostruisciPercorso(prev map[string]string, da, a string) []string {
	var rev []string
	for n := a; n != ""; n = prev[n] {
		rev = append(rev, n)
		if n == da {
			break
		}
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

// leggi carica le relazioni visibili ad acc.
func (g *grafoRelazioni) leggi(_ context.Context, acc Perimetro) ([]findingkit.Relazione, error) {
	rel, _, err := g.store.LeggiPer(nil, g.tetto, acc)
	return rel, err
}
