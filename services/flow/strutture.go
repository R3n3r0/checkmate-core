package flow

import (
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"sync"
	"time"
)

// voce è un elemento del risultato in ordine: l'esito di un nodo, un errore
// del run, o entrambi (un nodo fallito).
type voce struct {
	res NodeResult
	ha  bool
	err error
	// attesa: il nodo è WAITING (vedi inAttesa), il run non è finito.
	attesa bool
}

// ciclo è l'iterazione chiesta da un nodo con Items.
type ciclo struct {
	iter     model.Node
	idx      int // posizione dell'iteratore nell'ambito
	porta    string
	elementi []any
	troncato bool

	valle, dentro, collettori []model.Node
	membri                    map[uint]bool // dentro + collettori
	// attese sono i nodi dell'ambito, fuori dal ciclo e non a valle
	// dell'iteratore, che portano dati a un nodo del ciclo.
	attese  []uint
	avviato bool
}

// esito è ciò che un compito restituisce al coordinatore del suo ambito.
type esito struct {
	idx      int
	nodo     uint
	voci     []voce
	fallito  bool          // il nodo è fallito: l'ambito non avvia altro
	saltato  bool          // il nodo non si è attivato
	riusato  bool          // nodo (o ciclo intero) riusato dal run precedente
	ciclo    *ciclo        // il nodo ha chiesto di iterare
	chiude   *ciclo        // l'esito è quello di un ciclo
	completo bool          // per un ciclo: tutti i giri e i collettori senza errori
	durata   time.Duration // quanto ha impiegato il plugin (zero se riusato o saltato)
	attesa   bool          // il nodo è in attesa di una decisione esterna
}

// ambito esegue un insieme di nodi in ordine topologico, in parallelo dove le
// dipendenze lo permettono.
type ambito struct {
	x          *esecuzione
	nodi       []model.Node
	preds      map[uint][]uint // nodi a monte dentro l'ambito
	iterazione string
	forzati    map[uint]map[string]any
	radice     bool // l'ambito principale: l'unico in cui si riusa
	fr         *freno

	// outputs e activated sono letti e scritti dai compiti.
	mu        sync.Mutex
	outputs   map[uint]plugincontract.Output
	activated map[uint]bool

	// Il resto lo tocca solo il coordinatore (esegui).
	avviato   map[uint]bool
	finito    map[uint]bool
	assorbito map[uint]int // da quanti cicli in corso il nodo è eseguito
	cicli     map[int][]*ciclo
	slot      [][]voce // per posizione nell'ambito
	coda      []voce
	stabile   map[uint]bool // ripresa: il nodo ha lo stesso esito del run precedente
	riusato   map[uint]bool
	fermo     bool
	// attesa: un nodo dell'ambito è WAITING. I nodi barriera non partono:
	// il run non è finito, girano quando prosegue.
	attesa bool
}

func (x *esecuzione) nuovoAmbito(nodi []model.Node, iterazione string, forzati map[uint]map[string]any,
	outputs map[uint]plugincontract.Output, activated map[uint]bool, radice bool, padre *freno) *ambito {
	a := &ambito{
		x: x, nodi: nodi, iterazione: iterazione, forzati: forzati, radice: radice,
		fr:      &freno{padre: padre},
		outputs: outputs, activated: activated,
		preds:   map[uint][]uint{},
		avviato: map[uint]bool{}, finito: map[uint]bool{}, assorbito: map[uint]int{},
		cicli: map[int][]*ciclo{}, slot: make([][]voce, len(nodi)),
		riusato: map[uint]bool{},
	}
	dentro := make(map[uint]bool, len(nodi))
	for _, n := range nodi {
		dentro[n.ID] = true
	}
	for _, n := range nodi {
		visto := map[uint]bool{}
		for _, ed := range x.c.incoming[n.ID] {
			if dentro[ed.FromNodeID] && !visto[ed.FromNodeID] {
				visto[ed.FromNodeID] = true
				a.preds[n.ID] = append(a.preds[n.ID], ed.FromNodeID)
			}
		}
	}
	if radice && x.prev != nil {
		a.stabile = map[uint]bool{}
	}
	return a
}
