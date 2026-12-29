package test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/flow"
)

// fakeRunner è un pluginhost.Runner in-process usato per testare il flow senza
// compilare plugin reali.
type fakeRunner struct {
	manifest plugincontract.Manifest
	execFn   func(in plugincontract.Input) (plugincontract.Output, error)
}

func (f *fakeRunner) Manifest() plugincontract.Manifest { return f.manifest }
func (f *fakeRunner) Runtime() pluginhost.Runtime       { return pluginhost.RuntimeSo }
func (f *fakeRunner) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	return f.execFn(in)
}
func (f *fakeRunner) Close() error { return nil }

// TestWorkflowEndToEnd crea un workflow di due nodi (scan -> report) tramite il
// Service, lo esegue e verifica che i dati fluiscano lungo l'edge e che il run
// sia persistito.
func TestWorkflowEndToEnd(t *testing.T) {
	logger.InitLogger()
	db := apriDB(t)
	// Assicura le migration del modello di flow.
	assert.NoError(t, db.AutoMigrate(&model.Workflow{}, &model.Node{}, &model.Edge{}, &model.WorkflowRun{}, &model.NodeRun{}, &model.Finding{}, &model.FindingEvent{}))

	registry := pluginhost.NewRegistry()
	// scan-fake: produce open_ports (porta di uscita tipizzata).
	_, err := registry.Register(&fakeRunner{
		manifest: plugincontract.Manifest{Name: "scan-fake", APIVersion: plugincontract.APIVersion,
			Outputs: []plugincontract.Port{{Name: "open_ports", Type: "portlist"}}},
		execFn: func(in plugincontract.Input) (plugincontract.Output, error) {
			return plugincontract.Output{Data: map[string]any{"open_ports": []int{22, 8080}}}, nil
		},
	})
	assert.NoError(t, err)
	// report-fake: consuma open_ports e restituisce il conteggio.
	_, err = registry.Register(&fakeRunner{
		manifest: plugincontract.Manifest{Name: "report-fake", APIVersion: plugincontract.APIVersion,
			Inputs: []plugincontract.Port{{Name: "open_ports", Type: "portlist"}}},
		execFn: func(in plugincontract.Input) (plugincontract.Output, error) {
			ports, _ := in.Data["open_ports"].([]int)
			return plugincontract.Output{Data: map[string]any{"count": len(ports)}}, nil
		},
	})
	assert.NoError(t, err)

	service := flow.NewService(db, registry)

	// Crea il workflow: scan -> report, mappando open_ports sull'edge.
	created, err := service.Create(&dto.WorkflowCreateRequest{
		Name: "scan-then-report",
		Nodes: []dto.NodeCreateDTO{
			{Key: "a", Name: "scan", PluginID: "scan-fake@so"},
			{Key: "b", Name: "report", PluginID: "report-fake@so"},
		},
		Edges: []dto.EdgeCreateDTO{
			{FromKey: "a", FromPort: "open_ports", ToKey: "b", ToPort: "open_ports"},
		},
	})
	assert.NoError(t, err)
	assert.Len(t, created.Nodes, 2)
	assert.Len(t, created.Edges, 1)

	// Esegue il workflow.
	run, err := service.Run(context.Background(), created.ID)
	assert.NoError(t, err)
	assert.Equal(t, model.RunSuccess, run.Status)
	assert.Len(t, run.NodeRuns, 2)

	// Il nodo report deve aver ricevuto le 2 porte dal nodo scan via edge.
	var reportOut struct {
		Data struct {
			Count int `json:"count"`
		} `json:"data"`
	}
	// L'ultimo NodeRun (ordine topologico) è il report.
	last := run.NodeRuns[len(run.NodeRuns)-1]
	assert.NoError(t, json.Unmarshal(last.Output, &reportOut))
	assert.Equal(t, 2, reportOut.Data.Count)

	// Cleanup.
	db.Where("workflow_id = ?", created.ID).Delete(&model.Edge{})
	db.Where("workflow_id = ?", created.ID).Delete(&model.Node{})
	db.Delete(&model.Workflow{}, created.ID)
}

// TestWorkflowTypeMismatch verifica che un edge fra porte di tipo diverso venga
// rifiutato alla creazione: non tutti i plugin sono collegabili in cascata.
func TestWorkflowTypeMismatch(t *testing.T) {
	logger.InitLogger()
	db := apriDB(t)
	assert.NoError(t, db.AutoMigrate(&model.Workflow{}, &model.Node{}, &model.Edge{}, &model.WorkflowRun{}, &model.NodeRun{}, &model.Finding{}, &model.FindingEvent{}))

	registry := pluginhost.NewRegistry()
	// src produce un "report" (testo); sink accetta una "portlist": incompatibili.
	_, _ = registry.Register(&fakeRunner{
		manifest: plugincontract.Manifest{Name: "src-x", APIVersion: plugincontract.APIVersion,
			Outputs: []plugincontract.Port{{Name: "out", Type: "report"}}},
		execFn: func(in plugincontract.Input) (plugincontract.Output, error) { return plugincontract.Output{}, nil },
	})
	_, _ = registry.Register(&fakeRunner{
		manifest: plugincontract.Manifest{Name: "sink-x", APIVersion: plugincontract.APIVersion,
			Inputs: []plugincontract.Port{{Name: "in", Type: "portlist"}}},
		execFn: func(in plugincontract.Input) (plugincontract.Output, error) { return plugincontract.Output{}, nil },
	})

	service := flow.NewService(db, registry)
	_, err := service.Create(&dto.WorkflowCreateRequest{
		Name: "bad-flow",
		Nodes: []dto.NodeCreateDTO{
			{Key: "a", Name: "src", PluginID: "src-x@so"},
			{Key: "b", Name: "sink", PluginID: "sink-x@so"},
		},
		Edges: []dto.EdgeCreateDTO{{FromKey: "a", FromPort: "out", ToKey: "b", ToPort: "in"}},
	})
	assert.Error(t, err, "un edge fra report e portlist deve essere rifiutato")

	// Nessun workflow deve essere stato persistito.
	var count int64
	db.Model(&model.Workflow{}).Where("name = ?", "bad-flow").Count(&count)
	assert.Equal(t, int64(0), count)
}
