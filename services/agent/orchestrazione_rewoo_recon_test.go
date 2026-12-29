package agent

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/flow"
)

// Il fan-out materializza i task recon del piano come GIRI di un nodo worker a
// valle del planner (iterazione nativa), e i finding dei worker confluiscono in
// un collettore ai-report. Nessuno scheduler nuovo: è l'engine reale.
func TestFanOutReconVersoWorkerEReport(t *testing.T) {
	reg := &registroOrchestrazione{}
	mod := &modelloPiano{risposta: `{"compiti":[
		{"strumento":"tls-check@subprocess","obiettivo":"verifica il TLS di example.com","bersaglio":"example.com"},
		{"strumento":"tls-check@subprocess","obiettivo":"verifica il TLS di a.example.com","bersaglio":"a.example.com"}
	]}`}
	p := nuovoPlannerCon(reg, mod)

	cfg := cfgPlanner(t, map[string]any{
		"objective":   "valuta l'esposizione TLS del perimetro",
		"recon_tools": []string{idReconTLS},
	})
	wf := grafoIngaggio(cfg)

	// Il perimetro dell'ingaggio arriva al planner in Input.NetScope, come lo
	// porta la policy in produzione: qui lo inietta il gancio PrimaDelNodo.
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
	require.Equal(t, model.RunSuccess, res.Status, "run: %v", res.Err)

	// ReWOO: una sola Generate per decomporre, non un passo per task.
	assert.Equal(t, 1, mod.chiamate, "ReWOO: una sola Generate")

	// Fan-out: un giro worker per task recon del piano (due task).
	assert.Equal(t, 2, reg.giriWorker, "il fan-out crea un'esecuzione worker per ogni task recon")

	// I giri worker compaiono negli esiti con etichette di iterazione distinte
	// (identità del task = NodeRun.Iterazione, §5.3).
	iter := map[string]bool{}
	for _, nr := range res.Results {
		if nr.NodeID == 2 && nr.Status == model.RunSuccess {
			iter[nr.Iterazione] = true
		}
	}
	assert.Equal(t, map[string]bool{"0": true, "1": true}, iter, "i task recon sono giri distinti del worker")

	// Reporting: il collettore ai-report gira una volta sola e riceve i finding
	// di tutti i giri (nessun accoppiamento diretto worker→report).
	assert.Equal(t, 1, reg.giriCollect, "ai-report aggrega una volta sola")
	assert.Len(t, reg.raccolto, 2, "i finding dei worker confluiscono in ai-report")
}

// A ingaggio assente il planner non si attiva: il nodo planner fallisce, non
// c'è fan-out e nessun worker gira (comportamento identico a prima
// dell'orchestrazione).
func TestFanOutSenzaIngaggioNienteFanOut(t *testing.T) {
	reg := &registroOrchestrazione{}
	mod := &modelloPiano{risposta: `{"compiti":[
		{"strumento":"tls-check@subprocess","obiettivo":"x","bersaglio":"example.com"}
	]}`}
	p := nuovoPlannerCon(reg, mod)
	cfg := cfgPlanner(t, map[string]any{"objective": "x", "recon_tools": []string{idReconTLS}})
	wf := grafoIngaggio(cfg)

	op := flow.Opzioni{PrimaDelNodo: func(_ context.Context, node model.Node, _ string, in *plugincontract.Input) error {
		if node.PluginID == IDPlanner {
			in.NetScope = scopeIngaggio()
		}
		return nil
	}}

	// Run NON legato a un ingaggio.
	ctx := context.Background()
	res := flow.NewEngine(p).RunConOpzioni(ctx, wf, op)
	assert.Equal(t, model.RunFailed, res.Status)
	assert.Equal(t, 0, reg.giriWorker, "senza ingaggio il planner non si attiva e non c'è fan-out")
	assert.Equal(t, 0, mod.chiamate, "nessuna chiamata al modello senza ingaggio")
}
