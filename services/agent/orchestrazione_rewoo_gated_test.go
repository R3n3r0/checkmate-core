package agent

import (
	"context"
	"encoding/json"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/flow"
)

// attesaFinta è un errore che chiede all'engine di mettere il run in attesa, come
// fa approval-gate@builtin al lancio di un nodo gated (services/flow.inAttesa):
// riusa la meccanica WAITING già testata (services/flow/approvazione_test.go,
// ripresa_test.go) senza bisogno di un DB o del servizio delle approvazioni.
type attesaFinta struct{}

func (attesaFinta) Error() string  { return "il nodo attende un'approvazione (gated)" }
func (attesaFinta) InAttesa() bool { return true }

// registroGated è il registry decorato dal planner per l'E2E offensivo: conosce
// lo strumento offensivo gated (idOffMCP, porta d'ingresso "gate" con
// RequiresApproval), un worker recon che conta i giri e un collettore. Il nodo
// offensivo, al lancio, va in WAITING invece di eseguire: è il supporto
// STRUTTURALE al vincolo cardine (§5.2) — l'offensivo è un NODO gated, non una
// tool-call del worker.
type registroGated struct {
	mu         sync.Mutex
	giriWorker int
	lanciGated int
}

func (r *registroGated) manifest(id string) (plugincontract.Manifest, bool) {
	if id == idWorker {
		return plugincontract.Manifest{
			Name: "worker", APIVersion: 1, Category: plugincontract.CategoryWebAppScan,
			Inputs:  []plugincontract.Port{{Name: "data", Type: plugincontract.TypeAny}},
			Outputs: []plugincontract.Port{{Name: PortReport, Type: "text"}, {Name: plugincontract.FindingsPort, Type: "findings"}},
		}, true
	}
	m, ok := manifestPlannerFinti[id]
	return m, ok
}

func (r *registroGated) ManifestOf(id string) (plugincontract.Manifest, bool) { return r.manifest(id) }

func (r *registroGated) Get(id string) (pluginhost.Entry, bool) {
	m, ok := r.manifest(id)
	if !ok {
		return pluginhost.Entry{}, false
	}
	return pluginhost.Entry{ID: id, Name: m.Name, Runtime: pluginhost.RuntimeSubprocess, Manifest: m}, true
}

func (r *registroGated) List() []pluginhost.Entry {
	var out []pluginhost.Entry
	for _, id := range []string{idWorker, idReconTLS, idOffMCP} {
		if e, ok := r.Get(id); ok {
			out = append(out, e)
		}
	}
	return out
}

func (r *registroGated) Execute(_ context.Context, id string, _ plugincontract.Input) (plugincontract.Output, error) {
	switch id {
	case idWorker:
		r.mu.Lock()
		r.giriWorker++
		r.mu.Unlock()
		return plugincontract.Output{Data: map[string]any{PortReport: "worker ok"}}, nil
	case idOffMCP:
		// Il nodo offensivo gated: al lancio apre l'approvazione e il run va
		// WAITING (non esegue nulla finché un umano non decide).
		r.mu.Lock()
		r.lanciGated++
		r.mu.Unlock()
		return plugincontract.Output{}, attesaFinta{}
	}
	return plugincontract.Output{}, nil
}

// grafoOffensivo costruisce il grafo: planner → (task_offensivo) → nodo plugin
// gated. Il worker recon è collegato a PortTask ma, senza task recon nel piano,
// resta saltato: è la separazione STRUTTURALE degli stream (§5.2) — l'offensivo
// NON finisce al worker ReAct.
func grafoOffensivo(cfg json.RawMessage) model.Workflow {
	return model.Workflow{
		Nodes: []model.Node{
			{Model: gormModel(1), Name: "planner", PluginID: IDPlanner, Config: string(cfg)},
			{Model: gormModel(2), Name: "gated", PluginID: idOffMCP},
			{Model: gormModel(3), Name: "worker", PluginID: idWorker},
		},
		Edges: []model.Edge{
			// L'ingresso "gate" di idOffMCP è RequiresApproval: nel grafo reale lo
			// alimenterebbe approval-gate; qui l'engine grezzo non applica quella
			// validazione (è del servizio dei workflow) e il nodo gated va in
			// WAITING al lancio, come se l'approvazione fosse appena stata aperta.
			{FromNodeID: 1, FromPort: PortTaskOffensivo, ToNodeID: 2, ToPort: "gate"},
			{FromNodeID: 1, FromPort: PortTask, ToNodeID: 3, ToPort: "data"},
		},
	}
}

// Un task OFFENSIVO del piano si materializza come NODO del flow GATED che, al
// lancio, va in WAITING (vincolo cardine §5.2): esce sulla porta dedicata
// task_offensivo verso un nodo plugin con ingresso RequiresApproval, NON sul
// port iterativo del recon e NON al worker ReAct. (Il percorso recon → worker è
// coperto da TestFanOutReconVersoWorkerEReport.)
func TestFanOutOffensivoNodoGatedVaInWaiting(t *testing.T) {
	reg := &registroGated{}
	// Il modello propone un solo task, con uno strumento OFFENSIVO: il planner
	// lo classifica dal catalogo (DaGated) e lo emette su task_offensivo.
	mod := &modelloPiano{risposta: `{"compiti":[
		{"strumento":"mcp-audit@subprocess","obiettivo":"audit degli MCP","bersaglio":"www.example.com"}
	]}`}
	p := nuovoPlannerCon(reg, mod)

	cfg := cfgPlanner(t, map[string]any{
		"objective":       "valuta gli MCP del perimetro",
		"recon_tools":     []string{idReconTLS},
		"offensive_tools": []string{idOffMCP},
	})
	wf := grafoOffensivo(cfg)

	op := flow.Opzioni{
		PrimaDelNodo: func(_ context.Context, node model.Node, _ string, in *plugincontract.Input) error {
			if node.PluginID == IDPlanner {
				in.NetScope = scopeIngaggio()
			}
			return nil
		},
	}

	ctx := contestoIngaggio("rosso")
	res := flow.NewEngine(p).RunConOpzioni(ctx, wf, op)

	// ReWOO: una sola Generate.
	assert.Equal(t, 1, mod.chiamate, "ReWOO: una sola Generate")

	// Il run è WAITING: il nodo offensivo gated attende una decisione al lancio.
	require.Equal(t, model.RunWaiting, res.Status, "il nodo offensivo gated mette il run in attesa; err: %v", res.Err)
	assert.Equal(t, 1, reg.lanciGated, "il task offensivo si materializza come lancio del nodo gated")

	// Il nodo gated (ID 2) è in WAITING; il worker recon (ID 3) resta saltato
	// (nessun task recon → la porta task non spara): l'offensivo NON è finito al
	// worker (separazione STRUTTURALE degli stream, §5.2).
	statoNodo := map[uint]model.RunStatus{}
	for _, nr := range res.Results {
		statoNodo[nr.NodeID] = nr.Status
	}
	assert.Equal(t, model.RunWaiting, statoNodo[2], "il nodo offensivo va in WAITING al lancio")
	assert.Equal(t, 0, reg.giriWorker, "nessun task recon: il worker non gira, l'offensivo non lo tocca")
	assert.Equal(t, model.RunSkipped, statoNodo[3], "il worker recon resta saltato (porta task vuota)")
}
