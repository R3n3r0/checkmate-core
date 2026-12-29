package flow

import (
	"context"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// TestEngineCollectSenzaCiclo verifica che un nodo che aggrega resti utilizzabile
// anche in un flow senza iterazione: riceve il valore singolo come sempre.
func TestEngineCollectSenzaCiclo(t *testing.T) {
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "sorgente", PluginID: "sorgente"},
			{Model: gormID(2), Name: "raccogli", PluginID: "raccogli"},
		},
		Edges: []model.Edge{{FromNodeID: 1, FromPort: "out", ToNodeID: 2, ToPort: "in"}},
	}

	var ricevuto any
	exec := executorConManifest{
		aggregano: map[string]bool{"raccogli": true},
		fakeExecutor: fakeExecutor{fn: func(id string, in plugincontract.Input) (plugincontract.Output, error) {
			if id == "sorgente" {
				return plugincontract.Output{Data: map[string]any{"out": "singolo"}}, nil
			}
			ricevuto = in.Data["in"]
			return plugincontract.Output{Data: map[string]any{"out": true}}, nil
		}},
	}

	res := NewEngine(exec).Run(context.Background(), wf)
	if res.Status != model.RunSuccess {
		t.Fatalf("stato %s: %v", res.Status, res.Err)
	}
	if ricevuto != "singolo" {
		t.Fatalf("senza ciclo il nodo doveva ricevere il valore singolo, ha ricevuto %#v", ricevuto)
	}
}

// Un nodo a valle del collettore puo' avere ANCHE un ingresso che arriva da
// fuori dal ciclo: il caso tipico e' confrontare i risultati raccolti con una
// tabella di attesi, prodotta da un ramo indipendente. Quel ramo va eseguito
// prima, e a deciderlo e' l'ordine topologico globale — non la ricorsione
// dentro il ciclo, che altrimenti lo scavalcherebbe.
func TestEngineDopoIlCollettoreAttendeIRamiEsterni(t *testing.T) {
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "lista", PluginID: "lista"},
			{Model: gormID(2), Name: "lavora", PluginID: "lavora"},
			{Model: gormID(3), Name: "raccogli", PluginID: "raccogli"},
			// Ramo indipendente: nessun legame con l'iteratore.
			{Model: gormID(4), Name: "attesi", PluginID: "attesi"},
			{Model: gormID(5), Name: "confronta", PluginID: "confronta"},
		},
		Edges: []model.Edge{
			{FromNodeID: 1, FromPort: "out", ToNodeID: 2, ToPort: "in"},
			{FromNodeID: 2, FromPort: "out", ToNodeID: 3, ToPort: "in"},
			{FromNodeID: 3, FromPort: "out", ToNodeID: 5, ToPort: "reali"},
			{FromNodeID: 4, FromPort: "out", ToNodeID: 5, ToPort: "attesi"},
		},
	}

	var visti map[string]any
	exec := executorConManifest{
		aggregano: map[string]bool{"raccogli": true},
		fakeExecutor: fakeExecutor{fn: func(id string, in plugincontract.Input) (plugincontract.Output, error) {
			switch id {
			case "lista":
				return plugincontract.Output{Items: []any{1.0, 2.0}, ItemsPort: "out"}, nil
			case "lavora":
				return plugincontract.Output{Data: map[string]any{"out": in.Data["in"]}}, nil
			case "raccogli":
				return plugincontract.Output{Data: map[string]any{"out": in.Data["in"]}}, nil
			case "attesi":
				return plugincontract.Output{Data: map[string]any{"out": "tabella"}}, nil
			default:
				visti = in.Data
				return plugincontract.Output{Data: map[string]any{"out": true}}, nil
			}
		}},
	}

	res := NewEngine(exec).Run(context.Background(), wf)
	if res.Status != model.RunSuccess {
		t.Fatalf("stato %s: %v", res.Status, res.Err)
	}
	if visti == nil {
		t.Fatal("il nodo di confronto non e' stato eseguito")
	}
	if visti["attesi"] != "tabella" {
		t.Errorf("il ramo esterno non era pronto: attesi = %#v", visti["attesi"])
	}
	raccolti, ok := visti["reali"].([]any)
	if !ok || len(raccolti) != 2 {
		t.Errorf("reali = %#v, attesi i 2 valori raccolti", visti["reali"])
	}
}
