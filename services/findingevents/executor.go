// Package findingevents implementa il nodo finding-events@builtin: emette
// cosa il run in corso ha cambiato nello storico dei finding (nuovi,
// risolti, riaperti, cambiati), ognuno con proprietario, tag e criticità
// del suo host, così che i nodi a valle avvisino solo delle novità e
// instradino per proprietario.
//
// Di norma i finding si registrano a fine run (services/findings,
// RecordRunNodes), quando tutti i nodi hanno finito: un nodo non potrebbe
// saperne nulla. Per questo il nodo è una barriera dell'engine
// (flow.Opzioni.Barriera): parte per ultimo, quando nient'altro del run è in
// corso o pronto a partire, e subito prima il servizio dei workflow registra
// i finding raccolti fin lì (findings.RecordRunPartial) e mette le
// transizioni nella Fase del run, che il nodo legge dal contesto. Le regole
// di proprietà non cambiano: si risolve solo se gli esiti fin lì sono
// riusciti, e solo i finding di un nodo che ha guardato. A fine run la
// registrazione completa ritrova gli stessi finding già aggiornati e non
// duplica gli eventi.
//
// È un decoratore del registry come sla-breaches e l'agente: gestisce da
// sé il suo ID e passa tutto il resto al registry.
package findingevents

import (
	"context"
	"encoding/json"
	"sort"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
)

// Registro è ciò che il nodo usa del registry dei plugin, lo stesso insieme
// di slabreach.Registro: il decoratore può stare sotto gli altri.
type Registro interface {
	Execute(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error)
	ManifestOf(id string) (plugincontract.Manifest, bool)
	Get(id string) (pluginhost.Entry, bool)
	List() []pluginhost.Entry
}

// Metadati sono proprietario, tag e criticità degli host; findings.Store la
// soddisfa.
type Metadati interface {
	MetaFor(hosts []string) (map[string]model.AssetMeta, error)
}

// Executor decora il registry con il nodo finding-events.
type Executor struct {
	inner Registro
	// Findings va impostato dopo la creazione del servizio dei workflow,
	// che possiede lo store dei finding. nil = il nodo fallisce.
	Findings Metadati
}

// New decora il registry.
func New(inner Registro) *Executor {
	return &Executor{inner: inner}
}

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

// ChiamateParallele soddisfa flow.Concorrenza: il nodo legge dati già in
// memoria e i metadati dal database, più esecuzioni insieme non si danno
// fastidio.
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
		_, _, _, err := parseConfig(config)
		return err
	}
	if v, ok := e.inner.(validatore); ok {
		return v.ValidaConfig(pluginID, config)
	}
	return nil
}
