// Package findingsreport implementa il nodo findings-report@builtin: compone
// il report dello stato ATTUALE dei finding (letto dal database, con i
// filtri della config) e lo emette in tre forme: un riepilogo Markdown per
// notify, Slack e Teams; il report HTML completo della console; e un
// allegato (PDF, HTML o CSV) in base64 per notify(email).
//
// È un decoratore del registry come sla-breaches e l'agente: gestisce da sé
// il suo ID e passa tutto il resto al registry.
//
// Il nodo è una vista pura (docs/plugin-dev/03-findings.md): non emette
// l'uscita findings, quindi non apre, non risolve e non prende la proprietà
// di nessun finding.
package findingsreport

import (
	"context"
	"encoding/json"
	"io"
	"sort"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/findings"
)

// Registro è ciò che il nodo usa del registry dei plugin, lo stesso insieme
// di agent.Registro: il decoratore può stare sotto l'agente.
type Registro interface {
	Execute(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error)
	ManifestOf(id string) (plugincontract.Manifest, bool)
	Get(id string) (pluginhost.Entry, bool)
	List() []pluginhost.Entry
}

// Sorgente sono i dati del report; findings.Store la soddisfa.
type Sorgente interface {
	Report(f findings.Filter) (*findings.ReportData, error)
	Trend(f findings.Filter, giorni int) (*dto.FindingTrend, error)
	Conta(f findings.Filter) (int64, error)
	ContaEventi(f findings.Filter, tipo model.FindingEventType, da, a time.Time) (int64, error)
	WriteCSV(w io.Writer, f findings.Filter) error
}

// Executor decora il registry con il nodo findings-report.
type Executor struct {
	inner Registro
	// Findings va impostato dopo la creazione del servizio dei workflow,
	// che possiede lo store dei finding. nil = il nodo fallisce.
	Findings Sorgente
	// now è l'orologio dei periodi (risolti e confronto); i test lo
	// sostituiscono.
	now func() time.Time
}

// New decora il registry.
func New(inner Registro) *Executor {
	return &Executor{inner: inner, now: func() time.Time { return time.Now().UTC() }}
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

// ChiamateParallele soddisfa flow.Concorrenza: comporre un PDF di migliaia
// di finding tiene in memoria il documento intero, due insieme bastano.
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
