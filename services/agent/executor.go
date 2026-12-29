// Package agent implementa il nodo agente: un LLM (via CloudWeGo Eino) che,
// dato un obiettivo, sceglie a runtime quali plugin installati chiamare come
// strumenti e restituisce un report, la traccia dei passi e i finding.
//
// Il nodo gira nell'host, non in un sandbox: un plugin isolato non può
// chiamare gli altri plugin. Per questo è un decoratore del registry: gestisce
// da sé l'ID agent@builtin e passa tutto il resto al registry, e compare
// nell'elenco dei plugin con un manifest come gli altri.
//
// Il confine di fiducia nuovo è che le chiamate agli strumenti le sceglie il
// modello. I vincoli che valgono comunque, qualunque cosa il modello scriva:
//   - solo i plugin di allowed_tools (scan, webappscan, healthcheck; mai
//     l'agente stesso né altri nodi llm);
//   - ogni argomento-bersaglio dentro targets, senza DNS;
//   - ogni chiamata decisa da policy.Decidi come un nodo dell'engine, con il
//     soggetto di chi ha lanciato il run e l'origine agente (policy.go);
//   - tetti a passi, chiamate, tempo e dimensione delle uscite;
//   - nessuna operazione amministrativa: l'agente vede solo Execute.
//
// Vedi docs/plugins/agent.md e docs/SECURITY.md.
package agent

import (
	"context"
	"encoding/json"
	"sort"
	"time"

	"github.com/cloudwego/eino/components/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/policy"
)

// Registro è ciò che l'agente usa del registry dei plugin. Non c'è nulla per
// installare, disinstallare o caricare: l'agente non può farlo nemmeno se il
// modello lo chiedesse.
type Registro interface {
	Execute(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error)
	ManifestOf(id string) (plugincontract.Manifest, bool)
	Get(id string) (pluginhost.Entry, bool)
	List() []pluginhost.Entry
}

// FabbricaModello costruisce il chat model per il modello indicato (vuoto =
// quello delle impostazioni) e ritorna anche l'endpoint (schema e host) e il
// modello risolti, per la traccia.
type FabbricaModello func(ctx context.Context, nomeModello string) (m model.ToolCallingChatModel, endpoint, modelloRisolto string, err error)

// DefaultToolTimeout è il tempo massimo di una singola chiamata a uno
// strumento, comunque entro il timeout complessivo del nodo.
const DefaultToolTimeout = 2 * time.Minute

// Executor decora il registry con il nodo agente.
type Executor struct {
	inner Registro
	// NuovoModello costruisce il modello; i test lo sostituiscono con uno
	// finto che non usa la rete.
	NuovoModello FabbricaModello
	// ToolTimeout limita ogni chiamata a uno strumento.
	ToolTimeout time.Duration
	// LLM dà endpoint, chiave e modello di default; nil = solo l'ambiente
	// (settings.DaAmbiente). L'host vi collega le impostazioni della console.
	LLM SorgenteLLM
	// Policy dà le regole con cui decidere le chiamate agli strumenti:
	// l'host vi collega lo store delle regole del DB
	// (services/policystore). nil = solo le variabili d'ambiente.
	Policy policy.Fonte
	// regole, se non nil, dà le regole della policy al posto di Policy e
	// delle variabili (regoleDellaChiamata). Non è esportato: lo impostano
	// solo i test del package.
	regole func() *policy.Insieme
	// orologio dà l'ora delle decisioni della policy sulle chiamate, con
	// cui si valutano le finestre delle regole; nil = time.Now. Lo
	// sostituiscono solo i test del package.
	orologio func() time.Time
}

// New decora il registry.
func New(inner Registro) *Executor {
	e := &Executor{inner: inner, ToolTimeout: DefaultToolTimeout}
	e.NuovoModello = e.modelloOpenAI
	return e
}

// Execute esegue il nodo agente o, per ogni altro ID, delega al registry.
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

// ChiamateParalleleAgente è quante esecuzioni del nodo agente l'engine può
// avere in corso insieme. Il nodo è sicuro per l'uso concorrente (lo stato è
// per esecuzione), ma ogni esecuzione chiama il provider più volte e usa i
// plugin subprocess, che servono una chiamata alla volta: dieci agenti in
// parallelo dentro un ciclo moltiplicherebbero il costo e si contenderebbero
// gli stessi strumenti, consumando il loro timeout in coda. Uno alla volta è
// la scelta prudente, come per i subprocess.
const ChiamateParalleleAgente = 1

// concorrenza è flow.Concorrenza, ripetuta qui per non importare flow.
type concorrenza interface {
	ChiamateParallele(id string) int
}

// ChiamateParallele soddisfa flow.Concorrenza: per l'agente il valore fisso,
// per gli altri plugin quello del registry. Se il registry non lo sa dire,
// 1, lo stesso default prudente dell'engine.
func (e *Executor) ChiamateParallele(id string) int {
	if id == ID {
		return ChiamateParalleleAgente
	}
	if c, ok := e.inner.(concorrenza); ok {
		return c.ChiamateParallele(id)
	}
	return 1
}

// Get ritorna l'entry di un plugin, agente compreso.
func (e *Executor) Get(id string) (pluginhost.Entry, bool) {
	if id == ID {
		return Entry(), true
	}
	return e.inner.Get(id)
}

// List elenca i plugin del registry più l'agente, ordinati per ID come fa il
// registry.
func (e *Executor) List() []pluginhost.Entry {
	out := append(e.inner.List(), Entry())
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// validatore è flow.ValidatoreConfig, ripetuto qui per non importare flow.
type validatore interface {
	ValidaConfig(pluginID string, config json.RawMessage) error
}

// ValidaConfig verifica la config di un nodo prima di salvarlo: per l'agente
// controlla obiettivo, strumenti (installati, ammessi) e perimetro; per gli
// altri plugin delega al registry decorato, se sa farlo (gli altri nodi
// built-in, come sla-breaches), altrimenti non fa nulla.
func (e *Executor) ValidaConfig(pluginID string, config json.RawMessage) error {
	if pluginID != ID {
		if v, ok := e.inner.(validatore); ok {
			return v.ValidaConfig(pluginID, config)
		}
		return nil
	}
	_, err := parseConfig(config, e.manifestStrumento)
	return err
}

// manifestStrumento cerca il manifest di uno strumento nel solo registry:
// l'agente non è fra gli strumenti di se stesso.
func (e *Executor) manifestStrumento(id string) (plugincontract.Manifest, bool) {
	if id == ID {
		return plugincontract.Manifest{}, false
	}
	return e.inner.ManifestOf(id)
}
