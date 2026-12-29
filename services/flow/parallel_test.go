package flow

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"

	"go-va-continous-scanner/plugincontract"
)

// execProva è un executor finto con ctx, manifest e limite di concorrenza
// configurabili. Conta le chiamate per plugin e il massimo di chiamate in
// corso insieme.
type execProva struct {
	fn       func(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error)
	collects map[string]bool
	// liberi: nessun limite di chiamate per plugin (come un .so).
	liberi bool

	mu       sync.Mutex
	chiamate map[string]int
	inCorso  atomic.Int32
	picco    atomic.Int32
}

func (e *execProva) Execute(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error) {
	e.mu.Lock()
	if e.chiamate == nil {
		e.chiamate = map[string]int{}
	}
	e.chiamate[id]++
	e.mu.Unlock()
	n := e.inCorso.Add(1)
	defer e.inCorso.Add(-1)
	for {
		p := e.picco.Load()
		if n <= p || e.picco.CompareAndSwap(p, n) {
			break
		}
	}
	return e.fn(ctx, id, in)
}

func (e *execProva) ManifestOf(id string) (plugincontract.Manifest, bool) {
	return plugincontract.Manifest{Name: id, Collects: e.collects[id]}, true
}

func (e *execProva) ChiamateParallele(string) int {
	if e.liberi {
		return 0
	}
	return 1
}

func (e *execProva) quante(id string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.chiamate[id]
}

// elementi ritorna n elementi non nulli (un elemento nullo non attiva il giro).
func elementi(n int) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = float64(i)
	}
	return out
}

func engineCon(exec Executor, par int) *Engine {
	e := NewEngine(exec)
	e.MaxParallel = par
	return e
}

// firma riassume l'ordine dei risultati: nodo, giro, stato.
func firma(res Result) []string {
	out := make([]string, 0, len(res.Results))
	for _, r := range res.Results {
		out = append(out, fmt.Sprintf("%d/%s/%s", r.NodeID, r.Iterazione, r.Status))
	}
	return out
}
