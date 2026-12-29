package flow

import (
	"context"
	"encoding/json"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"

	"gorm.io/gorm"
)

// gormID costruisce un gorm.Model con l'ID indicato, per fissare gli ID dei nodi
// nei test senza passare dal database.
func gormID(id uint) gorm.Model { return gorm.Model{ID: id} }

// fakeExecutor esegue plugin finti in base al PluginID del nodo, così l'engine
// è testabile senza plugin reali.
type fakeExecutor struct {
	fn func(id string, in plugincontract.Input) (plugincontract.Output, error)
}

func (f fakeExecutor) Execute(_ context.Context, id string, in plugincontract.Input) (plugincontract.Output, error) {
	return f.fn(id, in)
}

// TestEngineDataPassing verifica che l'output di un nodo a monte arrivi al nodo
// a valle attraverso l'edge, mappato dalla porta di uscita a quella di ingresso.
func TestEngineDataPassing(t *testing.T) {
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "src", PluginID: "src"},
			{Model: gormID(2), Name: "dst", PluginID: "dst"},
		},
		Edges: []model.Edge{
			{FromNodeID: 1, FromPort: "open_ports", ToNodeID: 2, ToPort: "open_ports"},
		},
	}

	var received any
	exec := fakeExecutor{fn: func(id string, in plugincontract.Input) (plugincontract.Output, error) {
		switch id {
		case "src":
			return plugincontract.Output{Data: map[string]any{"open_ports": []int{80, 443}}}, nil
		case "dst":
			received = in.Data["open_ports"]
			return plugincontract.Output{Data: map[string]any{"ok": true}}, nil
		}
		t.Fatalf("plugin inatteso: %s", id)
		return plugincontract.Output{}, nil
	}}

	res := NewEngine(exec).Run(context.Background(), wf)
	if res.Status != model.RunSuccess {
		t.Fatalf("atteso SUCCESS, ottenuto %s (err=%v)", res.Status, res.Err)
	}
	got, ok := received.([]int)
	if !ok || len(got) != 2 || got[0] != 80 || got[1] != 443 {
		t.Fatalf("il nodo a valle non ha ricevuto le porte a monte: %#v", received)
	}
}

// TestEngineConfigPassthrough verifica che la config del nodo arrivi come Input.Config.
func TestEngineConfigPassthrough(t *testing.T) {
	wf := model.Workflow{
		Nodes: []model.Node{{Model: gormID(1), Name: "n", PluginID: "p", Config: `{"host":"127.0.0.1"}`}},
	}
	exec := fakeExecutor{fn: func(_ string, in plugincontract.Input) (plugincontract.Output, error) {
		var cfg struct {
			Host string `json:"host"`
		}
		_ = json.Unmarshal(in.Config, &cfg)
		if cfg.Host != "127.0.0.1" {
			t.Fatalf("config non passata: %q", string(in.Config))
		}
		return plugincontract.Output{}, nil
	}}
	if res := NewEngine(exec).Run(context.Background(), wf); res.Status != model.RunSuccess {
		t.Fatalf("atteso SUCCESS, ottenuto %s", res.Status)
	}
}

// TestEngineConditional verifica l'esecuzione condizionale: il nodo alert parte
// solo quando il nodo diff emette un valore sulla porta "drift".
func TestEngineConditional(t *testing.T) {
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "diff", PluginID: "diff"},
			{Model: gormID(2), Name: "alert", PluginID: "alert"},
		},
		Edges: []model.Edge{{FromNodeID: 1, FromPort: "drift", ToNodeID: 2, ToPort: "drift"}},
	}
	statusOf := func(res Result, id uint) model.RunStatus {
		for _, r := range res.Results {
			if r.NodeID == id {
				return r.Status
			}
		}
		return ""
	}

	// Caso A: drift presente -> alert eseguito.
	alertRuns := 0
	execA := fakeExecutor{fn: func(id string, in plugincontract.Input) (plugincontract.Output, error) {
		if id == "diff" {
			return plugincontract.Output{Data: map[string]any{"drift": map[string]any{"host": "h"}}}, nil
		}
		alertRuns++
		return plugincontract.Output{Data: map[string]any{"sent": true}}, nil
	}}
	resA := NewEngine(execA).Run(context.Background(), wf)
	if statusOf(resA, 2) != model.RunSuccess || alertRuns != 1 {
		t.Fatalf("con drift l'alert doveva partire: status=%s runs=%d", statusOf(resA, 2), alertRuns)
	}

	// Caso B: nessun drift (solo "ok") -> alert SALTATO e mai invocato.
	alertRuns = 0
	execB := fakeExecutor{fn: func(id string, in plugincontract.Input) (plugincontract.Output, error) {
		if id == "diff" {
			return plugincontract.Output{Data: map[string]any{"ok": true}}, nil
		}
		alertRuns++
		return plugincontract.Output{}, nil
	}}
	resB := NewEngine(execB).Run(context.Background(), wf)
	if statusOf(resB, 2) != model.RunSkipped || alertRuns != 0 {
		t.Fatalf("senza drift l'alert doveva essere saltato: status=%s runs=%d", statusOf(resB, 2), alertRuns)
	}
	if resB.Status != model.RunSuccess {
		t.Fatalf("un run con nodi saltati resta SUCCESS, non %s", resB.Status)
	}
}

// TestEngineCycleDetection verifica che un ciclo faccia fallire il run.
func TestEngineCycleDetection(t *testing.T) {
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), PluginID: "a"},
			{Model: gormID(2), PluginID: "b"},
		},
		Edges: []model.Edge{
			{FromNodeID: 1, ToNodeID: 2},
			{FromNodeID: 2, ToNodeID: 1},
		},
	}
	exec := fakeExecutor{fn: func(string, plugincontract.Input) (plugincontract.Output, error) {
		return plugincontract.Output{}, nil
	}}
	if res := NewEngine(exec).Run(context.Background(), wf); res.Status != model.RunFailed {
		t.Fatalf("un ciclo doveva fallire, stato=%s", res.Status)
	}
}
