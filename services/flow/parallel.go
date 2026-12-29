package flow

// Esecuzione parallela dei rami indipendenti.
//
// Un run è fatto di "ambiti": quello principale (tutto il grafo), uno per
// ogni giro di un ciclo (i nodi dentro il ciclo) e uno per i collettori di un
// ciclo. In ogni ambito un nodo parte appena tutti i suoi nodi a monte dello
// stesso ambito hanno finito; un ciclo parte quando l'iteratore ha finito e,
// in più, hanno finito i nodi esterni che portano dati dentro il ciclo (così
// ciò che i giri vedono non dipende da chi arriva prima). Le chiamate ai
// plugin sono limitate da:
//
//   - FLOW_MAX_PARALLEL chiamate in corso per run (pool);
//   - per plugin, quante ne dice Concorrenza (1 per i subprocess): la coda si
//     fa prima di far partire il timeout del nodo, che quindi misura solo
//     l'esecuzione;
//   - FLOW_MAX_PARALLEL giri contemporanei per ciclo.
//
// L'attesa del turno di un plugin non tiene occupato un posto del pool, e chi
// coordina (ambiti e cicli) non ne tiene mai uno: il pool lo prende solo chi
// sta per chiamare Execute, e lo rilascia appena Execute ritorna. Non ci sono
// quindi attese circolari, nemmeno con cicli annidati.
//
// Errori: quando un nodo fallisce, il suo ambito non avvia più nulla, e
// nemmeno gli ambiti nati da lui (i giri dei cicli in corso non ne avviano
// altri e i loro collettori non girano). Ciò che è già in esecuzione arriva in
// fondo e il suo esito viene registrato: è l'equivalente parallelo di
// "fuori da un ciclo un errore ferma il run". Dentro un ciclo l'errore ferma
// solo il suo giro; fra i collettori, solo i collettori. Con
// FLOW_MAX_PARALLEL=1 l'ordine di esecuzione è quello topologico, come
// prima.
//
// Determinismo: ogni esito finisce nella posizione del suo nodo nell'ordine
// topologico dell'ambito, i giri di un ciclo subito dopo l'iteratore e in
// ordine di elemento, e il collettore riceve i valori nell'ordine degli
// elementi. Results e l'errore del run (il primo nell'ordine topologico) non
// dipendono quindi dai tempi dei plugin.

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// esecuzione è lo stato di un run condiviso da tutti i suoi ambiti.
type esecuzione struct {
	e    *Engine
	c    *contesto
	par  int
	seq  bool          // par == 1: un compito alla volta, nella goroutine del chiamante
	pool chan struct{} // un posto per ogni chiamata a Execute in corso

	notMu    sync.Mutex
	notifica func(NodeResult)

	// Nodi barriera (Opzioni.Barriera) e la chiamata che li precede, fatta
	// una volta sola anche con più barriere.
	barriera  func(model.Node) bool
	primaFase func(ctx context.Context, risultati []NodeResult, senzaErrori bool)
	faseUna   sync.Once

	// Ganci attorno all'esecuzione di un nodo (Opzioni.PrimaDelNodo e
	// Opzioni.DopoIlNodo).
	prima func(ctx context.Context, node model.Node, iterazione string, in *plugincontract.Input) error
	dopo  func(ctx context.Context, node model.Node, iterazione string, out *plugincontract.Output) error

	// Ripresa: esiti del run precedente fuori dai cicli (per nodo) e dentro
	// i cicli (nell'ordine in cui erano stati salvati).
	prev      map[uint]NodeResult
	prevCiclo []NodeResult
}

func (x *esecuzione) prepara(prec []NodeResult) {
	x.prev = map[uint]NodeResult{}
	for _, r := range prec {
		if r.Iterazione == "" {
			x.prev[r.NodeID] = r
		} else {
			x.prevCiclo = append(x.prevCiclo, r)
		}
	}
}

// avvisa passa un esito a Opzioni.Notifica, una chiamata alla volta.
func (x *esecuzione) avvisa(r NodeResult) {
	if x.notifica == nil {
		return
	}
	x.notMu.Lock()
	defer x.notMu.Unlock()
	x.notifica(r)
}

// chiama esegue il plugin del nodo: prima il turno sul plugin, poi un posto
// nel pool, poi Execute con il timeout del nodo.
func (x *esecuzione) chiama(ctx context.Context, node model.Node, in plugincontract.Input) (plugincontract.Output, error) {
	rilascia, err := x.e.turno(ctx, node.PluginID)
	if err != nil {
		return plugincontract.Output{}, err
	}
	defer rilascia()
	select {
	case x.pool <- struct{}{}:
	case <-ctx.Done():
		return plugincontract.Output{}, ctx.Err()
	}
	defer func() { <-x.pool }()
	return x.e.executeNode(ctx, node, in)
}

// preparaIngresso applica Opzioni.PrimaDelNodo, se c'è.
func (x *esecuzione) preparaIngresso(ctx context.Context, node model.Node, iterazione string, in *plugincontract.Input) error {
	if x.prima == nil {
		return nil
	}
	return x.prima(ctx, node, iterazione, in)
}

// turno prende un posto fra le chiamate concesse al plugin (vedi
// Concorrenza) e ritorna la funzione che lo libera.
func (e *Engine) turno(ctx context.Context, id string) (func(), error) {
	n := 1
	if cc, ok := e.exec.(Concorrenza); ok {
		n = cc.ChiamateParallele(id)
	}
	if n <= 0 {
		return func() {}, nil
	}
	e.turniMu.Lock()
	if e.turni == nil {
		e.turni = map[string]chan struct{}{}
	}
	ch, ok := e.turni[id]
	if !ok || cap(ch) != n {
		// Un plugin reinstallato può cambiare limite: chi ha ancora il turno
		// sul vecchio canale lo rilascia lì.
		ch = make(chan struct{}, n)
		e.turni[id] = ch
	}
	e.turniMu.Unlock()
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("in attesa del turno sul plugin %q: %w", id, ctx.Err())
	}
}

// freno ferma l'avvio di nuovi compiti in un ambito e in tutti quelli nati
// da lui, senza interrompere ciò che è già in esecuzione.
type freno struct {
	padre  *freno
	tirato atomic.Bool
}

func (f *freno) attivo() bool {
	for g := f; g != nil; g = g.padre {
		if g.tirato.Load() {
			return true
		}
	}
	return false
}
