package findingevents

import (
	"context"
	"sync"

	"go-va-continous-scanner/services/findings"
)

// Fase è ciò che la registrazione parziale di un run ha prodotto. Il
// servizio dei workflow la crea a inizio run, la mette nel contesto con
// ConFase e la riempie con Registra prima che il nodo giri.
type Fase struct {
	RunID, WorkflowID uint

	mu          sync.Mutex
	registrata  bool
	transizioni []findings.Transizione
	senzaErrori bool
	err         error
}

// NuovaFase crea la fase di un run.
func NuovaFase(runID, workflowID uint) *Fase {
	return &Fase{RunID: runID, WorkflowID: workflowID}
}

// Registra salva l'esito della registrazione parziale: le transizioni, se
// gli esiti fin lì erano senza errori (altrimenti nulla è stato risolto) e
// l'errore del database, se c'è stato.
func (f *Fase) Registra(t []findings.Transizione, senzaErrori bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.registrata, f.transizioni, f.senzaErrori, f.err = true, t, senzaErrori, err
}

func (f *Fase) leggi() ([]findings.Transizione, bool, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.transizioni, f.senzaErrori, f.registrata, f.err
}

type chiaveFase struct{}

// ConFase mette la fase del run nel contesto con cui l'engine esegue i nodi.
func ConFase(ctx context.Context, f *Fase) context.Context {
	return context.WithValue(ctx, chiaveFase{}, f)
}

func faseDi(ctx context.Context) (*Fase, bool) {
	f, ok := ctx.Value(chiaveFase{}).(*Fase)
	return f, ok && f != nil
}

// IdentitaRun ritorna run e workflow del run in corso, se ctx è quello con
// cui il servizio dei workflow esegue i nodi: la fase c'è in ogni run. Gli
// altri nodi integrati la usano per sapere chi li sta eseguendo (per
// l'audit di asset-meta-sync@builtin); ok è false fuori da un workflow
// (POST /api/plugins/execute).
func IdentitaRun(ctx context.Context) (runID, workflowID uint, ok bool) {
	f, ok := faseDi(ctx)
	if !ok {
		return 0, 0, false
	}
	return f.RunID, f.WorkflowID, true
}

// Barriera dice se pluginID è il nodo: il servizio dei workflow la usa per
// flow.Opzioni.Barriera.
func Barriera(pluginID string) bool { return pluginID == ID }
