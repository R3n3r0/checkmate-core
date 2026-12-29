package approvals

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
)

// Registro è ciò che il nodo usa del registry dei plugin, lo stesso insieme
// degli altri nodi built-in: il decoratore può stare sotto l'agente.
type Registro interface {
	Execute(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error)
	ManifestOf(id string) (plugincontract.Manifest, bool)
	Get(id string) (pluginhost.Entry, bool)
	List() []pluginhost.Entry
}

// Attesa è l'errore con cui il nodo chiede all'engine di mettere il run in
// attesa: soddisfa l'interfaccia inAttesa di services/flow.
type Attesa struct {
	ID    uint
	Scade time.Time
	// NeiCicli: l'attesa vale anche dentro un giro di un ciclo (le
	// richieste della policy, legate al giro). Quelle di approval-gate no.
	NeiCicli bool
}

func (a *Attesa) Error() string {
	return fmt.Sprintf("in attesa di approvazione (richiesta %d, scade il %s UTC)", a.ID, a.Scade.UTC().Format("2006-01-02 15:04"))
}

// InAttesa soddisfa flow.inAttesa.
func (a *Attesa) InAttesa() bool { return true }

// AttesaNeiCicli dice all'engine che l'attesa può fermare un giro di un
// ciclo (flow.attesaNeiCicli).
func (a *Attesa) AttesaNeiCicli() bool { return a.NeiCicli }

// Executor decora il registry con il nodo approval-gate.
type Executor struct {
	inner Registro
	// Servizio va impostato all'avvio, quando ci sono database e chiave.
	// nil = il nodo fallisce.
	Servizio *Servizio
}

// New decora il registry.
func New(inner Registro) *Executor { return &Executor{inner: inner} }

// Execute esegue il nodo o, per ogni altro ID, delega al registry.
func (e *Executor) Execute(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error) {
	if id != ID {
		return e.inner.Execute(ctx, id, in)
	}
	return e.esegui(ctx, in)
}

// ManifestOf soddisfa flow.Descrittore.
func (e *Executor) ManifestOf(id string) (plugincontract.Manifest, bool) {
	if id == ID {
		return Manifest(), true
	}
	return e.inner.ManifestOf(id)
}

// Get ritorna l'entry di un plugin, nodo compreso.
func (e *Executor) Get(id string) (pluginhost.Entry, bool) {
	if id == ID {
		return Entry(), true
	}
	return e.inner.Get(id)
}

// List elenca i plugin del registry più il nodo, ordinati per ID.
func (e *Executor) List() []pluginhost.Entry {
	out := append(e.inner.List(), Entry())
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// concorrenza è flow.Concorrenza, ripetuta qui per non importare flow.
type concorrenza interface {
	ChiamateParallele(id string) int
}

// ChiamateParallele soddisfa flow.Concorrenza: il nodo legge e scrive una
// riga, più esecuzioni insieme non si danno fastidio.
func (e *Executor) ChiamateParallele(id string) int {
	if id == ID {
		return 4
	}
	if c, ok := e.inner.(concorrenza); ok {
		return c.ChiamateParallele(id)
	}
	return 1
}

// validatore è flow.ValidatoreConfig.
type validatore interface {
	ValidaConfig(pluginID string, config json.RawMessage) error
}

// ValidaConfig verifica la config del nodo prima di salvarlo; per gli altri
// plugin delega al registry, se sa farlo.
func (e *Executor) ValidaConfig(pluginID string, config json.RawMessage) error {
	if pluginID == ID {
		_, err := parseConfig(config)
		return err
	}
	if v, ok := e.inner.(validatore); ok {
		return v.ValidaConfig(pluginID, config)
	}
	return nil
}
