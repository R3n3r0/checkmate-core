// Package assetmetasync implementa il nodo asset-meta-sync@builtin: scrive
// proprietario, tag e criticità degli host (model.AssetMeta, la pagina
// Asset) a partire dalle righe dei nodi a monte, tipicamente un inventario
// autoritativo come una CMDB o un CSV. Così finding-events, sla-breaches e
// risk-score portano owner e criticità reali senza che qualcuno li ricopi a
// mano.
//
// È un sink che modifica dati condivisi, quindi è prudente per costruzione:
//
//   - scrive solo i campi elencati in fields (le note restano della
//     console), e un valore vuoto o assente nella riga non cancella nulla
//     se non con clear_empty;
//   - ogni valore passa dalla stessa validazione della console
//     (assets.Validate): una riga non valida viene scartata e riportata,
//     non scritta a metà;
//   - oltre max_rows righe o max_changes modifiche il nodo fallisce senza
//     scrivere: una sorgente sbagliata non riscrive tutta la tabella;
//   - le modifiche si salvano in una transazione (tutto o niente) e ognuna
//     finisce nell'audit log, con il workflow e il run che l'hanno fatta;
//   - con dry_run calcola e mostra le modifiche senza salvarle; senza
//     dry_run scrive solo dentro un run di workflow, non da
//     POST /api/plugins/execute.
//
// Non emette finding. È un decoratore del registry come gli altri nodi
// integrati: gestisce da sé il suo ID e passa tutto il resto al registry.
package assetmetasync

import (
	"context"
	"encoding/json"
	"sort"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
)

// Registro è ciò che il nodo usa del registry dei plugin, lo stesso insieme
// di slabreach.Registro: il decoratore può stare sopra o sotto gli altri.
type Registro interface {
	Execute(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error)
	ManifestOf(id string) (plugincontract.Manifest, bool)
	Get(id string) (pluginhost.Entry, bool)
	List() []pluginhost.Entry
}

// Archivio legge e scrive i metadati degli host; assets.Store lo soddisfa.
type Archivio interface {
	PerHost(hosts []string) (map[string]model.AssetMeta, error)
	Applica(righe []model.AssetMeta, actor string, conferma bool) error
}

// Executor decora il registry con il nodo asset-meta-sync.
type Executor struct {
	inner Registro
	// Assets è l'archivio dei metadati. nil = il nodo fallisce.
	Assets Archivio
	// Audit registra ogni modifica nell'audit log (audit.Store.Record). nil
	// = il nodo non scrive: una modifica senza traccia non è ammessa.
	Audit func(model.AuditEvent)
	// now è l'orologio; i test lo sostituiscono.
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

// ChiamateParallele soddisfa flow.Concorrenza: il nodo scrive, una
// sincronizzazione alla volta.
func (e *Executor) ChiamateParallele(id string) int {
	if id == ID {
		return 1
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
