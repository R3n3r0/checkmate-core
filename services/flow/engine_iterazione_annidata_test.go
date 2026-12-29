package flow

import (
	"context"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// TestEngineIterazioneRamoFuoriDalCiclo verifica che un nodo NON a valle
// dell'iteratore continui a girare una volta sola.
func TestEngineIterazioneRamoFuoriDalCiclo(t *testing.T) {
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "righe", PluginID: "sorgente"},
			{Model: gormID(2), Name: "nel ciclo", PluginID: "conta"},
			{Model: gormID(3), Name: "a parte", PluginID: "conta"},
		},
		Edges: []model.Edge{{FromNodeID: 1, FromPort: "out", ToNodeID: 2, ToPort: "in"}},
	}

	giri := map[string]int{}
	exec := fakeExecutor{fn: func(id string, in plugincontract.Input) (plugincontract.Output, error) {
		if id == "sorgente" {
			return plugincontract.Output{Items: []any{1.0, 2.0, 3.0, 4.0}}, nil
		}
		giri[id]++
		return plugincontract.Output{Data: map[string]any{"ok": true}}, nil
	}}

	res := NewEngine(exec).Run(context.Background(), wf)
	if res.Status != model.RunSuccess {
		t.Fatalf("stato %s: %v", res.Status, res.Err)
	}

	perNodo := map[uint]int{}
	for _, r := range res.Results {
		if r.Status == model.RunSuccess {
			perNodo[r.NodeID]++
		}
	}
	if perNodo[2] != 4 {
		t.Errorf("il nodo nel ciclo doveva girare 4 volte, ne ha fatte %d", perNodo[2])
	}
	if perNodo[3] != 1 {
		t.Errorf("il nodo fuori dal ciclo doveva girare una volta sola, ne ha fatte %d", perNodo[3])
	}
}

// TestEngineIterazioneAnnidata verifica i cicli dentro cicli e le etichette
// composte.
func TestEngineIterazioneAnnidata(t *testing.T) {
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "esterno", PluginID: "esterno"},
			{Model: gormID(2), Name: "interno", PluginID: "interno"},
			{Model: gormID(3), Name: "foglia", PluginID: "foglia"},
		},
		Edges: []model.Edge{
			{FromNodeID: 1, FromPort: "out", ToNodeID: 2, ToPort: "in"},
			{FromNodeID: 2, FromPort: "out", ToNodeID: 3, ToPort: "in"},
		},
	}

	var coppie []string
	exec := fakeExecutor{fn: func(id string, in plugincontract.Input) (plugincontract.Output, error) {
		switch id {
		case "esterno":
			return plugincontract.Output{Items: []any{"a", "b"}}, nil
		case "interno":
			esterno, _ := in.Data["in"].(string)
			return plugincontract.Output{Items: []any{esterno + "1", esterno + "2"}}, nil
		default:
			v, _ := in.Data["in"].(string)
			return plugincontract.Output{Data: map[string]any{"ok": v}}, nil
		}
	}}

	res := NewEngine(exec).Run(context.Background(), wf)
	if res.Status != model.RunSuccess {
		t.Fatalf("stato %s: %v", res.Status, res.Err)
	}
	coppie = valoriDelNodo(res, 3, "ok")
	atteso := []string{"a1", "a2", "b1", "b2"}
	if len(coppie) != len(atteso) {
		t.Fatalf("attesi %d giri, ottenuti %d: %v", len(atteso), len(coppie), coppie)
	}
	for i := range atteso {
		if coppie[i] != atteso[i] {
			t.Errorf("giro %d: %q invece di %q", i, coppie[i], atteso[i])
		}
	}

	// Le etichette dei cicli annidati si compongono col punto.
	var etichetteFoglia []string
	for _, r := range res.Results {
		if r.NodeID == 3 {
			etichetteFoglia = append(etichetteFoglia, r.Iterazione)
		}
	}
	for i, e := range []string{"0.0", "0.1", "1.0", "1.1"} {
		if etichetteFoglia[i] != e {
			t.Errorf("etichetta %d: %q invece di %q", i, etichetteFoglia[i], e)
		}
	}
}
