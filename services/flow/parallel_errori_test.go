package flow

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// Quando un nodo fallisce, il run non avvia altro; ciò che era già in
// esecuzione in un altro ramo arriva in fondo e viene registrato.
func TestParalleloErroreFermaIlRun(t *testing.T) {
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "lento", PluginID: "lento"},
			{Model: gormID(2), Name: "rotto", PluginID: "rotto"},
			{Model: gormID(3), Name: "dopo-lento", PluginID: "dopo"},
			{Model: gormID(4), Name: "dopo-rotto", PluginID: "dopo"},
		},
		Edges: []model.Edge{
			{FromNodeID: 1, FromPort: "out", ToNodeID: 3, ToPort: "in"},
			{FromNodeID: 2, FromPort: "out", ToNodeID: 4, ToPort: "in"},
		},
	}
	partito := make(chan struct{})
	exec := &execProva{fn: func(_ context.Context, id string, _ plugincontract.Input) (plugincontract.Output, error) {
		switch id {
		case "lento":
			close(partito)
			time.Sleep(50 * time.Millisecond)
		case "rotto":
			<-partito // fallisce mentre "lento" è in corso
			return plugincontract.Output{}, errors.New("rotto")
		}
		return plugincontract.Output{Data: map[string]any{"out": true}}, nil
	}}
	res := engineCon(exec, 4).Run(context.Background(), wf)
	if res.Status != model.RunFailed || res.Err == nil {
		t.Fatalf("atteso FAILED, ottenuto %s (%v)", res.Status, res.Err)
	}
	if got, atteso := firma(res), []string{"1//SUCCESS", "2//FAILED"}; !reflect.DeepEqual(got, atteso) {
		t.Fatalf("risultati %v, attesi %v: il nodo in corso finisce, nessun altro parte", got, atteso)
	}
	if exec.quante("dopo") != 0 {
		t.Fatal("dopo un errore non deve partire nessun nodo")
	}
}

// Con un errore fuori dal ciclo, un ciclo in corso non avvia altri giri e i
// suoi collettori non girano.
func TestParalleloErroreFrenaICicli(t *testing.T) {
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "lista", PluginID: "lista"},
			{Model: gormID(2), Name: "giro", PluginID: "giro"},
			{Model: gormID(3), Name: "raccogli", PluginID: "raccogli"},
			{Model: gormID(4), Name: "rotto", PluginID: "rotto"},
		},
		Edges: []model.Edge{
			{FromNodeID: 1, FromPort: "out", ToNodeID: 2, ToPort: "in"},
			{FromNodeID: 2, FromPort: "out", ToNodeID: 3, ToPort: "in"},
		},
	}
	primo := make(chan struct{})
	var una sync.Once
	exec := &execProva{collects: map[string]bool{"raccogli": true}, fn: func(_ context.Context, id string, _ plugincontract.Input) (plugincontract.Output, error) {
		switch id {
		case "lista":
			return plugincontract.Output{Items: elementi(50)}, nil
		case "giro":
			una.Do(func() { close(primo) })
			time.Sleep(10 * time.Millisecond)
		case "rotto":
			<-primo
			return plugincontract.Output{}, errors.New("rotto")
		}
		return plugincontract.Output{Data: map[string]any{"out": 1.0}}, nil
	}}
	res := engineCon(exec, 4).Run(context.Background(), wf)
	if res.Status != model.RunFailed {
		t.Fatalf("atteso FAILED, ottenuto %s", res.Status)
	}
	if n := exec.quante("giro"); n == 0 || n >= 50 {
		t.Errorf("giri eseguiti %d: dovevano fermarsi dopo l'errore", n)
	}
	if exec.quante("raccogli") != 0 {
		t.Error("il collettore di un ciclo frenato non deve girare")
	}
	for _, r := range res.Results {
		if r.NodeID == 1 && r.CicloCompleto {
			t.Error("un ciclo frenato non è completo")
		}
	}
}

// Un ciclo aspetta i rami esterni che portano dati ai suoi nodi: ogni giro
// vede il loro output, qualunque sia l'ordine dei nodi.
func TestParalleloCicloAttendeIngressiEsterni(t *testing.T) {
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "lista", PluginID: "lista"},
			{Model: gormID(2), Name: "esterno", PluginID: "esterno"},
			{Model: gormID(3), Name: "giro", PluginID: "giro"},
		},
		Edges: []model.Edge{
			{FromNodeID: 1, FromPort: "out", ToNodeID: 3, ToPort: "in"},
			{FromNodeID: 2, FromPort: "out", ToNodeID: 3, ToPort: "ext"},
		},
	}
	for _, par := range []int{1, 4} {
		exec := &execProva{fn: func(_ context.Context, id string, in plugincontract.Input) (plugincontract.Output, error) {
			switch id {
			case "lista":
				return plugincontract.Output{Items: []any{"a", "b", "c"}}, nil
			case "esterno":
				time.Sleep(5 * time.Millisecond)
				return plugincontract.Output{Data: map[string]any{"out": "tabella"}}, nil
			}
			ext, _ := in.Data["ext"].(string)
			return plugincontract.Output{Data: map[string]any{"ok": ext}}, nil
		}}
		res := engineCon(exec, par).Run(context.Background(), wf)
		if res.Status != model.RunSuccess {
			t.Fatalf("par %d: stato %s: %v", par, res.Status, res.Err)
		}
		got := valoriDelNodo(res, 3, "ok")
		if !reflect.DeepEqual(got, []string{"tabella", "tabella", "tabella"}) {
			t.Errorf("par %d: i giri dovevano vedere il ramo esterno: %v", par, got)
		}
	}
}
