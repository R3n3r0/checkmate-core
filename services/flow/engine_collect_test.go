package flow

import (
	"context"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// executorConManifest e' un fakeExecutor che sa anche dire quali plugin
// aggregano, come fa il registry reale.
type executorConManifest struct {
	fakeExecutor
	aggregano map[string]bool
}

func (e executorConManifest) ManifestOf(id string) (plugincontract.Manifest, bool) {
	return plugincontract.Manifest{Name: id, Collects: e.aggregano[id]}, true
}

// TestEngineCollect verifica la chiusura del ciclo: i nodi dentro girano una
// volta per elemento, il nodo che aggrega gira UNA VOLTA SOLA ricevendo la
// lista di tutto quanto raccolto.
func TestEngineCollect(t *testing.T) {
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "sorgente", PluginID: "sorgente"},
			{Model: gormID(2), Name: "elabora", PluginID: "elabora"},
			{Model: gormID(3), Name: "raccogli", PluginID: "raccogli"},
			{Model: gormID(4), Name: "report", PluginID: "report"},
		},
		Edges: []model.Edge{
			{FromNodeID: 1, FromPort: "out", ToNodeID: 2, ToPort: "in"},
			{FromNodeID: 2, FromPort: "out", ToNodeID: 3, ToPort: "in"},
			{FromNodeID: 3, FromPort: "out", ToNodeID: 4, ToPort: "in"},
		},
	}

	var raccoltoDaCollect any
	var giriElabora, giriCollect, giriReport int
	exec := executorConManifest{
		aggregano: map[string]bool{"raccogli": true},
		fakeExecutor: fakeExecutor{fn: func(id string, in plugincontract.Input) (plugincontract.Output, error) {
			switch id {
			case "sorgente":
				return plugincontract.Output{Items: []any{"a", "b", "c"}}, nil
			case "elabora":
				giriElabora++
				v, _ := in.Data["in"].(string)
				return plugincontract.Output{Data: map[string]any{"out": "<" + v + ">"}}, nil
			case "raccogli":
				giriCollect++
				raccoltoDaCollect = in.Data["in"]
				return plugincontract.Output{Data: map[string]any{"out": in.Data["in"]}}, nil
			default:
				giriReport++
				return plugincontract.Output{Data: map[string]any{"ok": true}}, nil
			}
		}},
	}

	res := NewEngine(exec).Run(context.Background(), wf)
	if res.Status != model.RunSuccess {
		t.Fatalf("stato %s: %v", res.Status, res.Err)
	}

	if giriElabora != 3 {
		t.Errorf("il nodo dentro il ciclo doveva girare 3 volte, ne ha fatte %d", giriElabora)
	}
	if giriCollect != 1 {
		t.Errorf("il nodo che aggrega doveva girare una volta sola, ne ha fatte %d", giriCollect)
	}
	if giriReport != 1 {
		t.Errorf("il nodo dopo l'aggregazione doveva girare una volta sola, ne ha fatte %d", giriReport)
	}

	lista, ok := raccoltoDaCollect.([]any)
	if !ok {
		t.Fatalf("il nodo che aggrega doveva ricevere una lista, ha ricevuto %#v", raccoltoDaCollect)
	}
	atteso := []string{"<a>", "<b>", "<c>"}
	if len(lista) != len(atteso) {
		t.Fatalf("attesi %d valori raccolti, ottenuti %d: %v", len(atteso), len(lista), lista)
	}
	for i := range atteso {
		if lista[i] != atteso[i] {
			t.Errorf("valore %d: %v invece di %q", i, lista[i], atteso[i])
		}
	}
}

// TestEngineCollectSaltaIGiriInattivi verifica che nel raccolto finiscano solo
// i giri che hanno davvero prodotto un valore: un filtro a monte che blocca un
// elemento non deve lasciare un buco nella lista.
func TestEngineCollectSaltaIGiriInattivi(t *testing.T) {
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "sorgente", PluginID: "sorgente"},
			{Model: gormID(2), Name: "filtro", PluginID: "filtro"},
			{Model: gormID(3), Name: "raccogli", PluginID: "raccogli"},
		},
		Edges: []model.Edge{
			{FromNodeID: 1, FromPort: "out", ToNodeID: 2, ToPort: "in"},
			{FromNodeID: 2, FromPort: "out", ToNodeID: 3, ToPort: "in"},
		},
	}

	var raccolto any
	exec := executorConManifest{
		aggregano: map[string]bool{"raccogli": true},
		fakeExecutor: fakeExecutor{fn: func(id string, in plugincontract.Input) (plugincontract.Output, error) {
			switch id {
			case "sorgente":
				return plugincontract.Output{Items: []any{1.0, 2.0, 3.0, 4.0}}, nil
			case "filtro":
				n, _ := in.Data["in"].(float64)
				if int(n)%2 != 0 {
					return plugincontract.Output{}, nil // dispari: non emette nulla
				}
				return plugincontract.Output{Data: map[string]any{"out": n}}, nil
			default:
				raccolto = in.Data["in"]
				return plugincontract.Output{Data: map[string]any{"out": true}}, nil
			}
		}},
	}

	res := NewEngine(exec).Run(context.Background(), wf)
	if res.Status != model.RunSuccess {
		t.Fatalf("stato %s: %v", res.Status, res.Err)
	}
	lista, _ := raccolto.([]any)
	if len(lista) != 2 {
		t.Fatalf("dovevano essere raccolti i soli 2 valori pari, ottenuti %v", lista)
	}
}
