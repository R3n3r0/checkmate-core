package flow

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// execATurni imita il runtime subprocess: un processo, una chiamata alla
// volta, e chi aspetta il turno rinuncia allo scadere del ctx.
type execATurni struct {
	turno  chan struct{}
	durata time.Duration
}

func (e *execATurni) Execute(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error) {
	if id == "lista" {
		return plugincontract.Output{Items: elementi(6)}, nil
	}
	select {
	case e.turno <- struct{}{}:
	case <-ctx.Done():
		return plugincontract.Output{}, fmt.Errorf("plugin occupato: %w", ctx.Err())
	}
	defer func() { <-e.turno }()
	select {
	case <-time.After(e.durata):
		return plugincontract.Output{Data: map[string]any{"ok": true}}, nil
	case <-ctx.Done():
		return plugincontract.Output{}, ctx.Err()
	}
}

func (e *execATurni) ChiamateParallele(id string) int { return 1 }

// Giri in parallelo sullo stesso plugin a turni: la coda si fa prima del
// timeout del nodo, quindi nessun giro scade aspettando gli altri, e niente
// si blocca.
func TestParalleloTurniETimeout(t *testing.T) {
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "lista", PluginID: "lista"},
			{Model: gormID(2), Name: "scan", PluginID: "scan"},
		},
		Edges: []model.Edge{{FromNodeID: 1, FromPort: "out", ToNodeID: 2, ToPort: "in"}},
	}
	exec := &execATurni{turno: make(chan struct{}, 1), durata: 30 * time.Millisecond}
	e := engineCon(exec, 4)
	// Sei giri da 30ms: in coda dentro il runner il quarto supererebbe 80ms.
	e.NodeTimeout = 80 * time.Millisecond

	fatto := make(chan Result, 1)
	go func() { fatto <- e.Run(context.Background(), wf) }()
	select {
	case res := <-fatto:
		if res.Status != model.RunSuccess {
			t.Fatalf("stato %s: %v", res.Status, res.Err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run bloccato")
	}
}

// Il timeout del run annulla tutti i rami in corso.
func TestParalleloTimeoutDelRun(t *testing.T) {
	wf := model.Workflow{Nodes: []model.Node{
		{Model: gormID(1), Name: "a", PluginID: "a"},
		{Model: gormID(2), Name: "b", PluginID: "b"},
		{Model: gormID(3), Name: "c", PluginID: "c"},
	}}
	exec := &execProva{fn: func(ctx context.Context, _ string, _ plugincontract.Input) (plugincontract.Output, error) {
		<-ctx.Done()
		return plugincontract.Output{}, ctx.Err()
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	res := engineCon(exec, 4).Run(ctx, wf)
	if time.Since(start) > 5*time.Second {
		t.Fatal("il timeout del run non ha fermato i rami")
	}
	if res.Status != model.RunFailed || !errors.Is(res.Err, context.DeadlineExceeded) {
		t.Fatalf("atteso FAILED per timeout, ottenuto %s (%v)", res.Status, res.Err)
	}
	if got := firma(res); !reflect.DeepEqual(got, []string{"1//FAILED", "2//FAILED", "3//FAILED"}) {
		t.Fatalf("risultati %v", got)
	}
}

func TestMaxParallelFromEnv(t *testing.T) {
	casi := map[string]int{"": DefaultMaxParallel, "1": 1, "8": 8, "0": DefaultMaxParallel, "boh": DefaultMaxParallel, "1000": limiteParallelismo}
	for v, want := range casi {
		t.Setenv(maxParallelEnv, v)
		if got := maxParallelFromEnv(); got != want {
			t.Errorf("FLOW_MAX_PARALLEL=%q: %d invece di %d", v, got, want)
		}
	}
}
