package agent

import (
	"context"
	"encoding/json"
	"sort"
	"time"

	"go-va-continous-scanner/helper"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/policy"

	"github.com/cloudwego/eino/components/model"
)

// NuovoPianificatore decora il registry con il planner.
func NuovoPianificatore(inner Registro) *Pianificatore {
	p := &Pianificatore{inner: inner}
	p.NuovoModello = p.modelloPlanner
	return p
}

// modelloPlanner è la FabbricaModello di produzione: identica a quella del
// worker (riuso di modelloOpenAI tramite un Executor usa-e-getta sulla stessa
// sorgente LLM), così planner e worker non costruiscono due client diversi.
func (p *Pianificatore) modelloPlanner(ctx context.Context, nome string) (model.ToolCallingChatModel, string, string, error) {
	e := &Executor{LLM: p.LLM}
	return e.modelloOpenAI(ctx, nome)
}

// Execute esegue il planner o, per ogni altro ID, delega al registry.
func (p *Pianificatore) Execute(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error) {
	if id != IDPlanner {
		return p.inner.Execute(ctx, id, in)
	}
	return p.esegui(ctx, in)
}

// ManifestOf soddisfa flow.Descrittore.
func (p *Pianificatore) ManifestOf(id string) (plugincontract.Manifest, bool) {
	if id == IDPlanner {
		return ManifestPlanner(), true
	}
	return p.inner.ManifestOf(id)
}

// Get ritorna l'entry del planner o quella del registry decorato.
func (p *Pianificatore) Get(id string) (pluginhost.Entry, bool) {
	if id == IDPlanner {
		return EntryPlanner(), true
	}
	return p.inner.Get(id)
}

// List elenca i plugin del registry decorato più il planner, ordinati per ID.
func (p *Pianificatore) List() []pluginhost.Entry {
	out := append(p.inner.List(), EntryPlanner())
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ChiamateParallele soddisfa flow.Concorrenza: il planner, come l'agente, uno
// alla volta (una chiamata al modello per esecuzione, plugin subprocess a
// valle). Per gli altri ID delega al registry decorato, se sa dirlo.
func (p *Pianificatore) ChiamateParallele(id string) int {
	if id == IDPlanner {
		return ChiamateParalleleAgente
	}
	if c, ok := p.inner.(concorrenza); ok {
		return c.ChiamateParallele(id)
	}
	return 1
}

// ValidaConfig verifica la config di un nodo prima di salvarlo: per il planner
// la sua config, per gli altri delega al registry decorato.
func (p *Pianificatore) ValidaConfig(pluginID string, config json.RawMessage) error {
	if pluginID != IDPlanner {
		if v, ok := p.inner.(validatore); ok {
			return v.ValidaConfig(pluginID, config)
		}
		return nil
	}
	_, err := parsePlannerConfig(config, p.inner.ManifestOf)
	return err
}

// adesso è l'ora con cui l'anteprima della policy valuta le finestre; i test lo
// sostituiscono.
func (p *Pianificatore) adesso() time.Time {
	if p.orologio != nil {
		return p.orologio()
	}
	return time.Now()
}

// regoleDelPiano sono le regole con cui fare l'anteprima della decisione di un
// task, come regoleDellaChiamata del worker.
func (p *Pianificatore) regoleDelPiano() *policy.Insieme {
	if p.regole != nil {
		return p.regole()
	}
	return policy.RegoleDa(p.Policy, helper.GetEnv)
}
