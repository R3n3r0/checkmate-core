package flow

import (
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

func TestImprontaGrafo(t *testing.T) {
	base := func() model.Workflow {
		return model.Workflow{
			Nodes: []model.Node{
				{Model: gormID(1), Name: "a", PluginID: "p@so", Config: `{"x":1,"y":"z"}`, PosX: 10},
				{Model: gormID(2), Name: "b", PluginID: "q@so"},
			},
			Edges: []model.Edge{{FromNodeID: 1, FromPort: "out", ToNodeID: 2, ToPort: "in"}},
		}
	}
	h := ImprontaGrafo(base())

	uguale := base()
	uguale.Nodes[0].Name, uguale.Nodes[0].PosX = "rinominato", 500
	uguale.Nodes[0].Config = `{ "y": "z", "x": 1 }`
	uguale.Nodes = []model.Node{uguale.Nodes[1], uguale.Nodes[0]}
	uguale.Edges[0].Model = gormID(99) // gli edge si ricreano a ogni salvataggio
	if ImprontaGrafo(uguale) != h {
		t.Error("nome, posizione, ordine e formato della config non devono cambiare l'impronta")
	}

	for nome, cambia := range map[string]func(*model.Workflow){
		"config":  func(w *model.Workflow) { w.Nodes[0].Config = `{"x":2,"y":"z"}` },
		"plugin":  func(w *model.Workflow) { w.Nodes[1].PluginID = "r@so" },
		"porta":   func(w *model.Workflow) { w.Edges[0].FromPort = "altro" },
		"edge":    func(w *model.Workflow) { w.Edges = nil },
		"nodo":    func(w *model.Workflow) { w.Nodes = append(w.Nodes, model.Node{Model: gormID(3), PluginID: "p@so"}) },
		"id nodo": func(w *model.Workflow) { w.Nodes[1].ID = 7; w.Edges[0].ToNodeID = 7 },
	} {
		w := base()
		cambia(&w)
		if ImprontaGrafo(w) == h {
			t.Errorf("cambiare %s deve cambiare l'impronta", nome)
		}
	}
}

// L'output salvato torna identico, compresa la differenza fra Items vuoto e
// assente, che decide se il nodo itera.
func TestOutputSalvato(t *testing.T) {
	for nome, out := range map[string]plugincontract.Output{
		"vuoto":    {Items: []any{}, ItemsPort: "out"},
		"assente":  {Data: map[string]any{"out": "x", "n": nil}},
		"elementi": {Items: []any{"a", 1.0}, Data: map[string]any{"conteggio": 2.0}, Render: []byte(`{"text":"t"}`)},
	} {
		nr := nodeRunDi(1, NodeResult{NodeID: 3, Status: model.RunSuccess, Output: out, CicloCompleto: true})
		r, ok := risultatoSalvato(nr)
		if !ok {
			t.Fatalf("%s: output non riletto", nome)
		}
		if (r.Output.Items == nil) != (out.Items == nil) || len(r.Output.Items) != len(out.Items) {
			t.Errorf("%s: Items %#v invece di %#v", nome, r.Output.Items, out.Items)
		}
		if r.Output.ItemsPort != out.ItemsPort || string(r.Output.Render) != string(out.Render) || len(r.Output.Data) != len(out.Data) {
			t.Errorf("%s: output %#v invece di %#v", nome, r.Output, out)
		}
		if !r.CicloCompleto || r.NodeID != 3 {
			t.Errorf("%s: metadati persi: %#v", nome, r)
		}
	}
	if _, ok := risultatoSalvato(model.NodeRun{Status: model.RunSuccess, Output: ""}); ok {
		t.Error("un nodo riuscito senza output leggibile non è riusabile")
	}
}
