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

// Due rami indipendenti e lenti durano quanto il più lento, non quanto la
// somma. Il punto d'incontro rende il test indipendente dai tempi: ciascun
// ramo aspetta che l'altro sia partito, cosa possibile solo se girano
// insieme.
func TestParalleloRamiIndipendenti(t *testing.T) {
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "a", PluginID: "a"},
			{Model: gormID(2), Name: "b", PluginID: "b"},
			{Model: gormID(3), Name: "fine-a", PluginID: "fine"},
			{Model: gormID(4), Name: "fine-b", PluginID: "fine"},
		},
		Edges: []model.Edge{
			{FromNodeID: 1, FromPort: "out", ToNodeID: 3, ToPort: "in"},
			{FromNodeID: 2, FromPort: "out", ToNodeID: 4, ToPort: "in"},
		},
	}
	const lento = 200 * time.Millisecond
	var partiti sync.WaitGroup
	partiti.Add(2)
	incontro := make(chan struct{})
	go func() { partiti.Wait(); close(incontro) }()

	exec := &execProva{fn: func(ctx context.Context, id string, _ plugincontract.Input) (plugincontract.Output, error) {
		if id == "a" || id == "b" {
			partiti.Done()
			select {
			case <-incontro:
			case <-time.After(5 * time.Second):
				return plugincontract.Output{}, errors.New("l'altro ramo non è mai partito: niente parallelismo")
			}
			time.Sleep(lento)
		}
		return plugincontract.Output{Data: map[string]any{"out": id}}, nil
	}}

	start := time.Now()
	res := engineCon(exec, 4).Run(context.Background(), wf)
	durata := time.Since(start)
	if res.Status != model.RunSuccess {
		t.Fatalf("stato %s: %v", res.Status, res.Err)
	}
	if durata >= 2*lento*9/10 {
		t.Errorf("i rami dovevano sovrapporsi: %s, quasi la somma (%s)", durata, 2*lento)
	}
	if exec.picco.Load() < 2 {
		t.Errorf("picco di chiamate contemporanee %d, atteso almeno 2", exec.picco.Load())
	}
	// Ordine topologico, non di arrivo.
	atteso := []string{"1//SUCCESS", "2//SUCCESS", "3//SUCCESS", "4//SUCCESS"}
	if got := firma(res); !reflect.DeepEqual(got, atteso) {
		t.Errorf("ordine dei risultati %v, atteso %v", got, atteso)
	}
}

// Con FLOW_MAX_PARALLEL=1 i nodi girano uno alla volta.
func TestParalleloUnoESequenziale(t *testing.T) {
	wf := model.Workflow{Nodes: []model.Node{
		{Model: gormID(1), PluginID: "a"}, {Model: gormID(2), PluginID: "b"}, {Model: gormID(3), PluginID: "c"},
	}}
	exec := &execProva{liberi: true, fn: func(context.Context, string, plugincontract.Input) (plugincontract.Output, error) {
		time.Sleep(5 * time.Millisecond)
		return plugincontract.Output{}, nil
	}}
	if res := engineCon(exec, 1).Run(context.Background(), wf); res.Status != model.RunSuccess {
		t.Fatalf("stato %s", res.Status)
	}
	if p := exec.picco.Load(); p != 1 {
		t.Fatalf("con parallelismo 1 il picco doveva essere 1, è %d", p)
	}
}
