package flow

import (
	"context"
	"errors"
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// ctxExecutor è un executor finto che vede il ctx passato dall'engine.
type ctxExecutor struct {
	fn func(ctx context.Context, id string) (plugincontract.Output, error)
}

func (c ctxExecutor) Execute(ctx context.Context, id string, _ plugincontract.Input) (plugincontract.Output, error) {
	return c.fn(ctx, id)
}

// TestEngineNodeTimeout verifica che, se il chiamante non fissa una scadenza,
// un nodo bloccato venga interrotto dal timeout per nodo invece di tenere
// fermo il run per sempre.
func TestEngineNodeTimeout(t *testing.T) {
	wf := model.Workflow{Nodes: []model.Node{{Model: gormID(1), Name: "lento", PluginID: "lento"}}}
	exec := ctxExecutor{fn: func(ctx context.Context, _ string) (plugincontract.Output, error) {
		<-ctx.Done() // un plugin che non risponde mai
		return plugincontract.Output{}, ctx.Err()
	}}

	e := NewEngine(exec)
	if e.NodeTimeout != DefaultNodeTimeout {
		t.Fatalf("timeout per nodo di default inatteso: %s", e.NodeTimeout)
	}
	e.NodeTimeout = 50 * time.Millisecond

	start := time.Now()
	res := e.Run(context.Background(), wf)
	if time.Since(start) > 5*time.Second {
		t.Fatalf("il timeout per nodo non è stato applicato: %s", time.Since(start))
	}
	if res.Status != model.RunFailed || !errors.Is(res.Err, context.DeadlineExceeded) {
		t.Fatalf("atteso FAILED per timeout, ottenuto %s (err=%v)", res.Status, res.Err)
	}
}

// TestEngineRispettaScadenzaDelChiamante verifica che una scadenza già
// presente nel ctx prevalga sul timeout per nodo.
func TestEngineRispettaScadenzaDelChiamante(t *testing.T) {
	wf := model.Workflow{Nodes: []model.Node{{Model: gormID(1), Name: "n", PluginID: "n"}}}
	var visto time.Time
	exec := ctxExecutor{fn: func(ctx context.Context, _ string) (plugincontract.Output, error) {
		visto, _ = ctx.Deadline()
		return plugincontract.Output{}, nil
	}}
	e := NewEngine(exec)
	e.NodeTimeout = time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	atteso, _ := ctx.Deadline()
	if res := e.Run(ctx, wf); res.Status != model.RunSuccess {
		t.Fatalf("atteso SUCCESS, ottenuto %s (err=%v)", res.Status, res.Err)
	}
	if !visto.Equal(atteso) {
		t.Fatalf("il nodo doveva ricevere la scadenza del chiamante (%s), ha visto %s", atteso, visto)
	}
}

func TestNodeTimeoutFromEnv(t *testing.T) {
	casi := map[string]time.Duration{
		"":    DefaultNodeTimeout,
		"30m": 30 * time.Minute,
		"0":   0,
		"boh": DefaultNodeTimeout,
		"-5s": DefaultNodeTimeout,
	}
	for v, want := range casi {
		t.Setenv(nodeTimeoutEnv, v)
		if got := nodeTimeoutFromEnv(); got != want {
			t.Errorf("FLOW_NODE_TIMEOUT=%q: ottenuto %s, atteso %s", v, got, want)
		}
	}
}
