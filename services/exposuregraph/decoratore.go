package exposuregraph

// I metodi del decoratore del registry: tutto ciò che non è l'ID del nodo
// passa al registry interno.

import (
	"context"
	"encoding/json"
	"sort"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
)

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

// ChiamateParallele soddisfa flow.Concorrenza: il grafo tiene in memoria
// fino a 50000 finding e 40000 relazioni, due ricerche insieme bastano.
func (e *Executor) ChiamateParallele(id string) int {
	if id == ID {
		return 2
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
