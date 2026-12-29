package agent

// Fan-out ReWOO end-to-end sull'ENGINE REALE (services/flow), non più sul solo
// planner: il piano prodotto dal planner si materializza come task del flow con
// l'ITERAZIONE NATIVA dell'engine (docs/DESIGN-AUDIT-PRODOTTO.md §5.3). Il
// planner emette un task alla volta su PortTask; un nodo worker a valle itera
// (un giro per task recon), e un collettore (Manifest.Collects, come ai-report,
// §5.5) aggrega i finding che i worker emettono sulla porta standard
// FindingsPort. Nessuna riscrittura dello scheduler: si usa ciò che l'engine
// già fa (iterazione + collettori), provato anche da services/flow/engine_test.
//
// Il worker è qui un nodo finto: il worker vero (agent@builtin) ha il suo loop
// react e i suoi test; qui conta solo che il fan-out crei un'esecuzione worker
// per ogni task recon e che i finding confluiscano nel collettore.
//
// I test veri e propri sono nei file fratelli dello stesso package:
// orchestrazione_rewoo_recon_test.go (fan-out recon) e
// orchestrazione_rewoo_gated_test.go (task offensivo gated). Qui restano solo
// gli helper e le fixture condivise.

import (
	"context"
	"encoding/json"
	"sync"

	einomodel "github.com/cloudwego/eino/components/model"
	"gorm.io/gorm"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
)

const (
	idWorker    = "worker@subprocess"
	idCollector = "ai-report@subprocess"
)

// registroOrchestrazione è il registry interno che il planner decora in questo
// test: conosce lo strumento recon (per la validazione della config del piano),
// un nodo worker finto che emette un finding per giro e un collettore
// (Collects) che aggrega i finding ricevuti.
type registroOrchestrazione struct {
	mu          sync.Mutex
	giriWorker  int
	giriCollect int
	raccolto    []any
}

func (r *registroOrchestrazione) manifest(id string) (plugincontract.Manifest, bool) {
	switch id {
	case idWorker:
		return plugincontract.Manifest{
			Name: "worker", APIVersion: 1, Category: plugincontract.CategoryWebAppScan,
			Inputs:  []plugincontract.Port{{Name: "data", Type: plugincontract.TypeAny}},
			Outputs: []plugincontract.Port{{Name: PortReport, Type: "text"}, {Name: plugincontract.FindingsPort, Type: "findings"}},
		}, true
	case idCollector:
		return plugincontract.Manifest{
			Name: "ai-report", APIVersion: 1, Category: plugincontract.CategoryTransform, Collects: true,
			Inputs:  []plugincontract.Port{{Name: plugincontract.FindingsPort, Type: "findings"}},
			Outputs: []plugincontract.Port{{Name: "report", Type: "report"}},
		}, true
	}
	m, ok := manifestPlannerFinti[id]
	return m, ok
}

func (r *registroOrchestrazione) ManifestOf(id string) (plugincontract.Manifest, bool) {
	return r.manifest(id)
}

func (r *registroOrchestrazione) Get(id string) (pluginhost.Entry, bool) {
	m, ok := r.manifest(id)
	if !ok {
		return pluginhost.Entry{}, false
	}
	return pluginhost.Entry{ID: id, Name: m.Name, Runtime: pluginhost.RuntimeSubprocess, Manifest: m}, true
}

func (r *registroOrchestrazione) List() []pluginhost.Entry {
	var out []pluginhost.Entry
	for _, id := range []string{idWorker, idCollector, idReconTLS} {
		if e, ok := r.Get(id); ok {
			out = append(out, e)
		}
	}
	return out
}

func (r *registroOrchestrazione) Execute(_ context.Context, id string, in plugincontract.Input) (plugincontract.Output, error) {
	switch id {
	case idWorker:
		// Un giro worker per task recon: legge il task (dato non fidato) ed
		// emette un finding sulla porta standard, come il worker vero.
		r.mu.Lock()
		r.giriWorker++
		n := r.giriWorker
		r.mu.Unlock()
		finding := map[string]any{"asset": "example.com", "kind": "tls", "key": "worker", "title": "task " + jsonInt(n)}
		return plugincontract.Output{Data: map[string]any{
			PortReport:                  "worker ok",
			plugincontract.FindingsPort: []any{finding},
		}}, nil
	case idCollector:
		// Il collettore gira una volta sola e riceve la lista di tutti i
		// contributi dei giri (§5.5: i worker non si accoppiano al report).
		r.mu.Lock()
		r.giriCollect++
		if lista, ok := in.Data[plugincontract.FindingsPort].([]any); ok {
			r.raccolto = lista
		}
		r.mu.Unlock()
		return plugincontract.Output{Data: map[string]any{"report": "aggregato"}}, nil
	}
	return plugincontract.Output{}, nil
}

func jsonInt(n int) string { b, _ := json.Marshal(n); return string(b) }

// grafoIngaggio costruisce il grafo: planner → worker (itera i task recon) →
// ai-report (Collects). È il grafo che l'operatore comporrebbe in console.
func grafoIngaggio(cfg json.RawMessage) model.Workflow {
	return model.Workflow{
		Nodes: []model.Node{
			{Model: gormModel(1), Name: "planner", PluginID: IDPlanner, Config: string(cfg)},
			{Model: gormModel(2), Name: "worker", PluginID: idWorker},
			{Model: gormModel(3), Name: "ai-report", PluginID: idCollector},
		},
		Edges: []model.Edge{
			{FromNodeID: 1, FromPort: PortTask, ToNodeID: 2, ToPort: "data"},
			{FromNodeID: 2, FromPort: plugincontract.FindingsPort, ToNodeID: 3, ToPort: plugincontract.FindingsPort},
		},
	}
}

func gormModel(id uint) gorm.Model { return gorm.Model{ID: id} }

// nuovoPlannerCon costruisce un Pianificatore su un registry dato (non quello di
// default), con un modello finto.
func nuovoPlannerCon(reg Registro, mod *modelloPiano) *Pianificatore {
	p := NuovoPianificatore(reg)
	p.NuovoModello = func(context.Context, string) (einomodel.ToolCallingChatModel, string, string, error) {
		return mod, "finto", "copione", nil
	}
	return p
}
