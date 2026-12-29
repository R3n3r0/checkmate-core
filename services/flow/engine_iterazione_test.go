package flow

import (
	"context"
	"errors"
	"strconv"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// TestEngineIterazione verifica il caso che ha motivato Items: un nodo consegna
// una lista di righe e il sottografo a valle viene eseguito una volta per riga.
func TestEngineIterazione(t *testing.T) {
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "righe", PluginID: "sorgente"},
			{Model: gormID(2), Name: "elabora", PluginID: "elabora"},
			{Model: gormID(3), Name: "invia", PluginID: "invia"},
		},
		Edges: []model.Edge{
			{FromNodeID: 1, FromPort: "out", ToNodeID: 2, ToPort: "in"},
			{FromNodeID: 2, FromPort: "out", ToNodeID: 3, ToPort: "in"},
		},
	}

	var visti []string
	exec := fakeExecutor{fn: func(id string, in plugincontract.Input) (plugincontract.Output, error) {
		switch id {
		case "sorgente":
			return plugincontract.Output{Items: []any{
				map[string]any{"host": "10.0.0.1"},
				map[string]any{"host": "10.0.0.2"},
				map[string]any{"host": "10.0.0.3"},
			}}, nil
		case "elabora":
			riga, _ := in.Data["in"].(map[string]any)
			return plugincontract.Output{Data: map[string]any{"out": riga["host"]}}, nil
		default:
			// Con i giri in parallelo l'ordine delle chiamate non è garantito:
			// si guarda l'ordine dei risultati, che invece lo è.
			host, _ := in.Data["in"].(string)
			return plugincontract.Output{Data: map[string]any{"ok": host}}, nil
		}
	}}

	res := NewEngine(exec).Run(context.Background(), wf)
	if res.Status != model.RunSuccess {
		t.Fatalf("stato %s, errore: %v", res.Status, res.Err)
	}
	visti = valoriDelNodo(res, 3, "ok")
	if len(visti) != 3 {
		t.Fatalf("il nodo finale doveva girare 3 volte, ne ha fatte %d: %v", len(visti), visti)
	}
	for i, atteso := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"} {
		if visti[i] != atteso {
			t.Errorf("giro %d: ricevuto %q, atteso %q", i, visti[i], atteso)
		}
	}

	// La sorgente gira una volta sola; i nodi a valle una per elemento, e ogni
	// risultato deve portare l'etichetta del giro.
	perNodo := map[uint][]string{}
	for _, r := range res.Results {
		perNodo[r.NodeID] = append(perNodo[r.NodeID], r.Iterazione)
	}
	if len(perNodo[1]) != 1 || perNodo[1][0] != "" {
		t.Errorf("la sorgente doveva girare una volta senza etichetta: %v", perNodo[1])
	}
	for _, id := range []uint{2, 3} {
		if len(perNodo[id]) != 3 {
			t.Fatalf("nodo %d: %d esecuzioni, attese 3", id, len(perNodo[id]))
		}
		for i, e := range perNodo[id] {
			if e != strconv.Itoa(i) {
				t.Errorf("nodo %d giro %d: etichetta %q", id, i, e)
			}
		}
	}
}

// valoriDelNodo ritorna, nell'ordine dei risultati, le stringhe che il nodo
// ha messo sulla porta indicata nelle esecuzioni riuscite.
func valoriDelNodo(res Result, id uint, porta string) []string {
	var out []string
	for _, r := range res.Results {
		if r.NodeID == id && r.Status == model.RunSuccess {
			v, _ := r.Output.Data[porta].(string)
			out = append(out, v)
		}
	}
	return out
}

// TestEngineIterazioneErroreSuUnElemento verifica che una riga malformata non
// faccia perdere le altre: il giro fallisce, gli altri proseguono, e il run
// complessivo risulta comunque FAILED perché qualcosa è andato storto.
func TestEngineIterazioneErroreSuUnElemento(t *testing.T) {
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "righe", PluginID: "sorgente"},
			{Model: gormID(2), Name: "elabora", PluginID: "elabora"},
		},
		Edges: []model.Edge{{FromNodeID: 1, FromPort: "out", ToNodeID: 2, ToPort: "in"}},
	}

	exec := fakeExecutor{fn: func(id string, in plugincontract.Input) (plugincontract.Output, error) {
		if id == "sorgente" {
			return plugincontract.Output{Items: []any{"buona-1", "rotta", "buona-2"}}, nil
		}
		v, _ := in.Data["in"].(string)
		if v == "rotta" {
			return plugincontract.Output{}, errors.New("riga malformata")
		}
		return plugincontract.Output{Data: map[string]any{"ok": v}}, nil
	}}

	res := NewEngine(exec).Run(context.Background(), wf)
	if res.Status != model.RunFailed {
		t.Fatalf("un elemento fallito deve marcare il run FAILED, stato %s", res.Status)
	}
	riusciti := valoriDelNodo(res, 2, "ok")
	if len(riusciti) != 2 {
		t.Fatalf("gli altri due elementi dovevano essere elaborati comunque: %v", riusciti)
	}

	var falliti int
	for _, r := range res.Results {
		if r.NodeID == 2 && r.Status == model.RunFailed {
			falliti++
		}
	}
	if falliti != 1 {
		t.Fatalf("atteso un solo giro fallito, trovati %d", falliti)
	}
}
