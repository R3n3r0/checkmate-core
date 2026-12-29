package pluginhost

import (
	"context"
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
)

// EsecutoreCompleto è ciò che il limitatore di concorrenza decora: Execute,
// più i metodi che l'engine del flow e il controller dei plugin leggono dal
// registry (o dal decoratore dell'agente che lo avvolge). Li elenca tutti
// così che, incorporato nel limitatore, il decoratore risultante soddisfi le
// stesse asserzioni di tipo di prima (flow.Descrittore, flow.Concorrenza,
// flow.ValidatoreConfig, controller.PluginCatalog): il limitatore sovrascrive
// solo Execute e lascia passare il resto.
type EsecutoreCompleto interface {
	Execute(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error)
	Get(id string) (Entry, bool)
	List() []Entry
	ManifestOf(id string) (plugincontract.Manifest, bool)
	ChiamateParallele(id string) int
	ValidaConfig(pluginID string, config json.RawMessage) error
}

// DefaultMaxConcorrenza è il tetto di default alle esecuzioni di plugin/nodi
// contemporanee, fra tutti i run e l'esecuzione singola via API. È un valore
// prudente: basta ai nodi in parallelo di qualche run insieme (FLOW_MAX_PARALLEL
// è 4 di default) senza lasciare che un principal saturi host e rete avviando
// esecuzioni illimitate.
const DefaultMaxConcorrenza = 8

// LimiteConcorrenza decora un esecutore con un semaforo GLOBALE: non più di
// Max esecuzioni di plugin/nodi insieme, qualunque sia la loro origine (i nodi
// di un run del flow, l'agente, POST /api/plugins/execute). Chi arriva a
// semaforo pieno aspetta il proprio turno, o esce se il contesto scade prima
// (il timeout del nodo, l'annullamento della richiesta): così la coda non
// consuma il timeout dentro il plugin.
//
// Il semaforo NON avvolge le chiamate che l'agente fa ai suoi strumenti: quelle
// passano dall'esecutore interno che l'agente decora, non da questo limitatore.
// È voluto, e necessario: un nodo agente tiene un posto mentre gira, e se i suoi
// strumenti ne chiedessero altri dallo stesso semaforo, con più agenti insieme
// il semaforo si bloccherebbe. L'agente ha già tetti propri a passi, chiamate e
// tempo.
type LimiteConcorrenza struct {
	EsecutoreCompleto
	sem chan struct{}
}

// NuovoLimiteConcorrenza avvolge inner con un semaforo da max posti. max <= 0
// significa nessun limite: ritorna nil, e il chiamante usa inner così com'è
// (nessun costo, comportamento identico a prima). È ciò che permette ai test di
// disattivarlo con MAX_ESECUZIONI_CONCORRENTI=0.
func NuovoLimiteConcorrenza(inner EsecutoreCompleto, max int) *LimiteConcorrenza {
	if max <= 0 {
		return nil
	}
	return &LimiteConcorrenza{EsecutoreCompleto: inner, sem: make(chan struct{}, max)}
}

// Execute prende un posto nel semaforo prima di eseguire, e lo libera alla
// fine. Se il contesto scade mentre aspetta, esce senza eseguire.
func (l *LimiteConcorrenza) Execute(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error) {
	select {
	case l.sem <- struct{}{}:
	case <-ctx.Done():
		return plugincontract.Output{}, ctx.Err()
	}
	defer func() { <-l.sem }()
	return l.EsecutoreCompleto.Execute(ctx, id, in)
}
