package exposuregraph

// Il grafo e la ricerca dei percorsi.
//
// I nodi sono entità identificate dalla loro impronta (findingkit.ImprontaEntita):
// gli host dei finding (tipo asset), le entità delle relazioni (service,
// workload, image, identity, role, bucket...), le zone della config e
// l'origine, internet. Un finding non è un nodo: è una debolezza dell'entità
// a cui appartiene (l'host del suo asset, porta compresa, o l'entità di un
// arco has-finding).
//
// Gli archi sono di due classi:
//   - raggiungibilità (exposes, routes-to, e da una zona ai suoi host): chi
//     è su un capo arriva all'altro senza bisogno di altro;
//   - controllo (runs-on, can-assume, can-access, member-of verso il gruppo,
//     ogni tipo sconosciuto): si attraversano solo da un'entità già
//     compromessa.
//
// Un'entità è compromessa se ha una debolezza (un finding aperto, non
// soppresso, da pivot_severity in su: sua, o ereditata dall'immagine che
// esegue con un arco runs) oppure se è stata raggiunta con un arco di
// controllo: chi controlla un workload ne ha l'identità, chi ha l'identità
// assume i suoi ruoli. Un percorso è una sequenza di archi da un entry point
// a un bersaglio che arriva a compromettere il bersaglio. La ricerca è una
// visita in ampiezza per entry point, sugli stati (entità, compromessa),
// limitata a max_depth archi: il primo percorso che trova per ogni coppia è
// il più corto, e a parità quello con le impronte più basse, sempre lo
// stesso da un run all'altro.

import (
	"go-va-continous-scanner/plugins/findingkit"
)

// Tipi delle entità che il nodo crea da sé.
const (
	tipoAsset = "asset"
	tipoZona  = "zone"
)

// nodo è un'entità del grafo.
type nodo struct {
	id, label, kind, host string
	// deboli sono le debolezze sopra la soglia, dirette o ereditate.
	deboli                  []*voce
	entry, bersaglio        bool
	motivoEntry, motivoBers string
	criticita               string
	owner                   string
	tags                    []string
}

// arco è un arco orientato; pivot = di controllo.
type arco struct {
	da, a, tipo string
	pivot       bool
}

type grafo struct {
	nodi    map[string]*nodo
	uscenti map[string][]arco
	radice  string
	archi   int
}

func (g *grafo) nodo(id, label, kind string) *nodo {
	n := g.nodi[id]
	if n == nil {
		if label == "" {
			label = id
		}
		n = &nodo{id: id, label: label, kind: kind}
		g.nodi[id] = n
		return n
	}
	if n.label == id && label != "" {
		n.label = label
	}
	if n.kind == "" {
		n.kind = kind
	}
	return n
}

func (g *grafo) collega(da, a, tipo string, pivot bool) {
	if da == a {
		return
	}
	for _, e := range g.uscenti[da] {
		if e.a == a && e.tipo == tipo && e.pivot == pivot {
			return
		}
	}
	g.uscenti[da] = append(g.uscenti[da], arco{da: da, a: a, tipo: tipo, pivot: pivot})
	g.archi++
}

func (g *grafo) asset(host string) *nodo {
	n := g.nodo(findingkit.ImprontaEntita(tipoAsset, host), host, tipoAsset)
	n.host = host
	return n
}

// diPivot dice se un tipo di relazione è di controllo.
func diPivot(tipo string) bool {
	switch tipo {
	case findingkit.RelEspone, findingkit.RelInstrada:
		return false
	}
	return true
}

func aggiungiDebole(n *nodo, v *voce) {
	for _, x := range n.deboli {
		if x.fp == v.fp {
			return
		}
	}
	n.deboli = append(n.deboli, v)
}
