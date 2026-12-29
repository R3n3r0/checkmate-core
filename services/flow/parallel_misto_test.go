package flow

import (
	"context"
	"math/rand/v2"
	"reflect"
	"strconv"
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// grafoMisto ha rami indipendenti, un ciclo con collettore, un ramo esterno
// che entra dopo il collettore e un nodo condizionale che resta saltato.
func grafoMisto() model.Workflow {
	return model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "lista", PluginID: "lista"},
			{Model: gormID(2), Name: "lavora", PluginID: "lavora"},
			{Model: gormID(3), Name: "dopo", PluginID: "dopo"},
			{Model: gormID(4), Name: "raccogli", PluginID: "raccogli"},
			{Model: gormID(5), Name: "attesi", PluginID: "attesi"},
			{Model: gormID(6), Name: "confronta", PluginID: "confronta"},
			{Model: gormID(7), Name: "solo", PluginID: "solo"},
			{Model: gormID(8), Name: "mai", PluginID: "mai"},
		},
		Edges: []model.Edge{
			{FromNodeID: 1, FromPort: "out", ToNodeID: 2, ToPort: "in"},
			{FromNodeID: 2, FromPort: "out", ToNodeID: 3, ToPort: "in"},
			{FromNodeID: 3, FromPort: "out", ToNodeID: 4, ToPort: "in"},
			{FromNodeID: 4, FromPort: "out", ToNodeID: 6, ToPort: "reali"},
			{FromNodeID: 5, FromPort: "out", ToNodeID: 6, ToPort: "attesi"},
			{FromNodeID: 7, FromPort: "niente", ToNodeID: 8, ToPort: "in"},
		},
	}
}

func execMisto(ritardo func() time.Duration) *execProva {
	return &execProva{
		liberi:   true,
		collects: map[string]bool{"raccogli": true},
		fn: func(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error) {
			time.Sleep(ritardo())
			switch id {
			case "lista":
				items := make([]any, 12)
				for i := range items {
					items[i] = strconv.Itoa(i)
				}
				return plugincontract.Output{Items: items, ItemsPort: "out"}, nil
			case "lavora", "dopo":
				v, _ := in.Data["in"].(string)
				return plugincontract.Output{Data: map[string]any{"out": v + "+" + id}}, nil
			case "solo":
				return plugincontract.Output{Data: map[string]any{"altro": 1.0}}, nil
			default:
				return plugincontract.Output{Data: map[string]any{"out": in.Data}}, nil
			}
		},
	}
}

// Results ha lo stesso ordine a ogni esecuzione e con ogni parallelismo,
// anche quando i plugin finiscono in un ordine casuale.
func TestParalleloOrdineDeterministico(t *testing.T) {
	riferimento := engineCon(execMisto(func() time.Duration { return 0 }), 1).Run(context.Background(), grafoMisto())
	if riferimento.Status != model.RunSuccess {
		t.Fatalf("stato %s: %v", riferimento.Status, riferimento.Err)
	}
	atteso := firma(riferimento)
	for i := range 15 {
		ex := execMisto(func() time.Duration { return time.Duration(rand.IntN(3000)) * time.Microsecond })
		res := engineCon(ex, 4).Run(context.Background(), grafoMisto())
		if got := firma(res); !reflect.DeepEqual(got, atteso) {
			t.Fatalf("esecuzione %d: ordine %v, atteso %v", i, got, atteso)
		}
		if !reflect.DeepEqual(res.Results[len(res.Results)-1].Output, riferimento.Results[len(riferimento.Results)-1].Output) {
			t.Fatalf("esecuzione %d: il confronto ha ricevuto dati diversi", i)
		}
	}
}

// I giri di un ciclo girano in parallelo, ma il collettore riceve i valori
// nell'ordine degli elementi e i risultati restano in ordine di giro.
func TestParalleloIterazioniInOrdine(t *testing.T) {
	ex := execMisto(func() time.Duration { return time.Duration(rand.IntN(4000)) * time.Microsecond })
	res := engineCon(ex, 4).Run(context.Background(), grafoMisto())
	if res.Status != model.RunSuccess {
		t.Fatalf("stato %s: %v", res.Status, res.Err)
	}
	if ex.picco.Load() < 2 {
		t.Errorf("i giri dovevano sovrapporsi, picco %d", ex.picco.Load())
	}
	if p := ex.picco.Load(); p > 4 {
		t.Errorf("superato FLOW_MAX_PARALLEL: picco %d", p)
	}

	var raccolto []any
	var giri []string
	for _, r := range res.Results {
		switch r.NodeID {
		case 4:
			raccolto, _ = r.Output.Data["out"].(map[string]any)["in"].([]any)
		case 3:
			giri = append(giri, r.Iterazione)
		}
	}
	if len(raccolto) != 12 || len(giri) != 12 {
		t.Fatalf("raccolti %d valori su %d giri, attesi 12", len(raccolto), len(giri))
	}
	for i := range 12 {
		if want := strconv.Itoa(i) + "+lavora+dopo"; raccolto[i] != want {
			t.Errorf("valore %d: %v invece di %q", i, raccolto[i], want)
		}
		if giri[i] != strconv.Itoa(i) {
			t.Errorf("risultato %d del giro %q", i, giri[i])
		}
	}
}
