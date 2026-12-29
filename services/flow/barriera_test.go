package flow

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// Il nodo barriera aspetta anche i rami che non gli sono collegati: parte
// quando lo scanner lento dell'altro ramo ha finito, e PrimaFase vede gli
// esiti di entrambi gli scanner, non quelli dei nodi a valle della barriera.
func TestBarrieraAspettaIlRestoDelRun(t *testing.T) {
	for _, par := range []int{1, 4} {
		d := &diario{}
		wf := model.Workflow{
			Nodes: []model.Node{
				{Model: gormID(1), Name: "veloce", PluginID: "veloce"},
				{Model: gormID(2), Name: "lento", PluginID: "lento"},
				{Model: gormID(3), Name: "eventi", PluginID: "eventi"},
				{Model: gormID(4), Name: "notifica", PluginID: "notifica"},
			},
			Edges: []model.Edge{
				{FromNodeID: 1, FromPort: "findings", ToNodeID: 3, ToPort: "findings"},
				{FromNodeID: 3, FromPort: "new", ToNodeID: 4, ToPort: "findings"},
			},
		}
		exec := &execProva{liberi: true, fn: func(_ context.Context, id string, _ plugincontract.Input) (plugincontract.Output, error) {
			if id == "lento" {
				time.Sleep(50 * time.Millisecond)
			}
			d.scrivi(id)
			return plugincontract.Output{Data: map[string]any{"findings": []any{}, "new": []any{"x"}}}, nil
		}}
		res := engineCon(exec, par).RunConOpzioni(context.Background(), wf, d.opzioni())
		if res.Status != model.RunSuccess {
			t.Fatalf("par %d: %v", par, res.Err)
		}
		if d.fasi != 1 || !d.pulito {
			t.Fatalf("par %d: PrimaFase chiamata %d volte, pulito %v", par, d.fasi, d.pulito)
		}
		if len(d.visti) != 2 || d.visti[0] != 1 || d.visti[1] != 2 {
			t.Fatalf("par %d: PrimaFase ha visto %v, attesi i nodi 1 e 2", par, d.visti)
		}
		lento, prima, eventi, notifica := d.posizione("lento"), d.posizione("prima-fase"), d.posizione("eventi"), d.posizione("notifica")
		if !(lento < prima && prima < eventi && eventi < notifica) {
			t.Fatalf("par %d: ordine %v", par, d.voci)
		}
		if got := firma(res); len(got) != 4 {
			t.Fatalf("par %d: risultati %v", par, got)
		}
	}
}

// Due barriere: PrimaFase una volta sola, e la seconda barriera, a valle
// della prima, parte dopo di lei.
func TestBarrieraPiuNodiUnaSolaPrimaFase(t *testing.T) {
	d := &diario{}
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "scan", PluginID: "scan"},
			{Model: gormID(2), Name: "eventi-a", PluginID: "eventi"},
			{Model: gormID(3), Name: "eventi-b", PluginID: "eventi"},
			{Model: gormID(4), Name: "eventi-c", PluginID: "eventi"},
		},
		Edges: []model.Edge{
			{FromNodeID: 1, FromPort: "findings", ToNodeID: 2, ToPort: "findings"},
			{FromNodeID: 2, FromPort: "result", ToNodeID: 4, ToPort: "findings"},
		},
	}
	exec := &execProva{liberi: true, fn: func(context.Context, string, plugincontract.Input) (plugincontract.Output, error) {
		return plugincontract.Output{Data: map[string]any{"findings": []any{}, "result": map[string]any{}}}, nil
	}}
	res := engineCon(exec, 4).RunConOpzioni(context.Background(), wf, d.opzioni())
	if res.Status != model.RunSuccess || d.fasi != 1 || exec.quante("eventi") != 3 {
		t.Fatalf("stato %s err %v, fasi %d, eventi %d", res.Status, res.Err, d.fasi, exec.quante("eventi"))
	}
	if len(d.visti) != 1 || d.visti[0] != 1 {
		t.Fatalf("PrimaFase ha visto %v, atteso solo lo scanner", d.visti)
	}
}

// Un nodo fallito ferma il run prima della barriera: né PrimaFase né il nodo
// barriera girano.
func TestBarrieraNonGiraDopoUnErrore(t *testing.T) {
	d := &diario{}
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "scan", PluginID: "scan"},
			{Model: gormID(2), Name: "rotto", PluginID: "rotto"},
			{Model: gormID(3), Name: "eventi", PluginID: "eventi"},
		},
		Edges: []model.Edge{{FromNodeID: 1, FromPort: "findings", ToNodeID: 3, ToPort: "findings"}},
	}
	exec := &execProva{liberi: true, fn: func(_ context.Context, id string, _ plugincontract.Input) (plugincontract.Output, error) {
		if id == "rotto" {
			time.Sleep(10 * time.Millisecond)
			return plugincontract.Output{}, errors.New("guasto")
		}
		return plugincontract.Output{Data: map[string]any{"findings": []any{}}}, nil
	}}
	res := engineCon(exec, 4).RunConOpzioni(context.Background(), wf, d.opzioni())
	if res.Status != model.RunFailed || d.fasi != 0 || exec.quante("eventi") != 0 {
		t.Fatalf("stato %s, fasi %d, eventi %d", res.Status, d.fasi, exec.quante("eventi"))
	}
}

// Dopo un ciclo chiuso da collect la barriera vede anche i giri; dentro il
// ciclo invece fallisce, senza chiamare il plugin.
func TestBarrieraECicli(t *testing.T) {
	ciclo := func(dentro bool) (model.Workflow, *execProva) {
		wf := model.Workflow{
			Nodes: []model.Node{
				{Model: gormID(1), Name: "split", PluginID: "split"},
				{Model: gormID(2), Name: "scan", PluginID: "scan"},
				{Model: gormID(3), Name: "collect", PluginID: "collect"},
				{Model: gormID(4), Name: "eventi", PluginID: "eventi"},
			},
			Edges: []model.Edge{
				{FromNodeID: 1, FromPort: "out", ToNodeID: 2, ToPort: "in"},
				{FromNodeID: 2, FromPort: "findings", ToNodeID: 3, ToPort: "in"},
			},
		}
		if dentro {
			wf.Edges = append(wf.Edges, model.Edge{FromNodeID: 2, FromPort: "findings", ToNodeID: 4, ToPort: "findings"})
		} else {
			wf.Edges = append(wf.Edges, model.Edge{FromNodeID: 3, FromPort: "out", ToNodeID: 4, ToPort: "findings"})
		}
		exec := &execProva{liberi: true, collects: map[string]bool{"collect": true},
			fn: func(_ context.Context, id string, _ plugincontract.Input) (plugincontract.Output, error) {
				switch id {
				case "split":
					return plugincontract.Output{Items: elementi(3), ItemsPort: "out"}, nil
				case "collect":
					return plugincontract.Output{Data: map[string]any{"out": []any{}}}, nil
				}
				return plugincontract.Output{Data: map[string]any{"findings": []any{}}}, nil
			}}
		return wf, exec
	}

	wf, exec := ciclo(false)
	d := &diario{}
	res := engineCon(exec, 4).RunConOpzioni(context.Background(), wf, d.opzioni())
	if res.Status != model.RunSuccess || d.fasi != 1 {
		t.Fatalf("dopo il ciclo: stato %s err %v fasi %d", res.Status, res.Err, d.fasi)
	}
	giri := 0
	for _, id := range d.visti {
		if id == 2 {
			giri++
		}
	}
	if giri != 3 {
		t.Fatalf("PrimaFase ha visto %v, attesi i 3 giri dello scanner", d.visti)
	}

	wf, exec = ciclo(true)
	d = &diario{}
	res = engineCon(exec, 4).RunConOpzioni(context.Background(), wf, d.opzioni())
	if res.Status != model.RunFailed || res.Err == nil || !strings.Contains(res.Err.Error(), "dentro un ciclo") {
		t.Fatalf("dentro il ciclo: stato %s err %v", res.Status, res.Err)
	}
	if exec.quante("eventi") != 0 || d.fasi != 0 {
		t.Fatalf("il plugin barriera è stato chiamato %d volte, fasi %d", exec.quante("eventi"), d.fasi)
	}
}
