package test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/flow"
)

// gateFinto ha l'ID del nodo di approvazione (approval-gate@builtin): qui
// approva sempre, passando l'ingresso su approved.
type gateFinto struct{}

func (gateFinto) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{Name: "approval-gate", APIVersion: plugincontract.APIVersion,
		Inputs: []plugincontract.Port{{Name: "in", Type: plugincontract.TypeAny}},
		Outputs: []plugincontract.Port{
			{Name: "pending", Type: "alert"},
			{Name: "approved", Type: plugincontract.TypeAny},
		}}
}
func (gateFinto) Runtime() pluginhost.Runtime { return "builtin" }
func (gateFinto) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	return plugincontract.Output{Data: map[string]any{"approved": in.Data["in"], "pending": map[string]any{"title": "t"}}}, nil
}
func (gateFinto) Close() error { return nil }

// TestPortaConApprovazione verifica RequiresApproval: la porta si collega
// solo all'uscita approved di approval-gate, e l'host rifiuta un valore su
// quella porta che non sia passato dal gate.
func TestPortaConApprovazione(t *testing.T) {
	logger.InitLogger()
	db := apriDB(t)
	require.NoError(t, db.AutoMigrate(&model.Workflow{}, &model.Node{}, &model.Edge{},
		&model.WorkflowRun{}, &model.NodeRun{}, &model.Finding{}, &model.FindingEvent{}, &model.Trigger{}, &model.TriggerAssetRun{}, &model.TriggerLease{}, &model.WorkflowRevision{}, &model.PluginState{}))

	registry := pluginhost.NewRegistry()
	_, err := registry.Register(gateFinto{})
	require.NoError(t, err)
	_, err = registry.Register(&fakeRunner{
		manifest: plugincontract.Manifest{Name: "piano-finto", APIVersion: plugincontract.APIVersion,
			Outputs: []plugincontract.Port{{Name: "plan", Type: plugincontract.TypeAny}}},
		execFn: func(plugincontract.Input) (plugincontract.Output, error) {
			return plugincontract.Output{Data: map[string]any{"plan": map[string]any{"items": 1}}}, nil
		},
	})
	require.NoError(t, err)
	eseguiti := 0
	_, err = registry.Register(&fakeRunner{
		manifest: plugincontract.Manifest{Name: "azione-finta", APIVersion: plugincontract.APIVersion,
			Inputs: []plugincontract.Port{{Name: "plan", Type: plugincontract.TypeAny, RequiresApproval: true}}},
		execFn: func(in plugincontract.Input) (plugincontract.Output, error) {
			eseguiti++
			return plugincontract.Output{Data: map[string]any{"ok": in.Data["plan"] != nil}}, nil
		},
	})
	require.NoError(t, err)

	service := flow.NewService(db, registry)
	nodi := []dto.NodeCreateDTO{
		{Key: "p", Name: "piano", PluginID: "piano-finto@so"},
		{Key: "g", Name: "gate", PluginID: pluginhost.NodoApprovazione},
		{Key: "a", Name: "azione", PluginID: "azione-finta@so"},
	}

	t.Run("collegamento diretto rifiutato", func(t *testing.T) {
		_, err := service.Create(&dto.WorkflowCreateRequest{
			Name: "senza-gate", Nodes: nodi,
			Edges: []dto.EdgeCreateDTO{{FromKey: "p", FromPort: "plan", ToKey: "a", ToPort: "plan"}},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "approved")
	})

	t.Run("uscita sbagliata del gate rifiutata", func(t *testing.T) {
		_, err := service.Create(&dto.WorkflowCreateRequest{
			Name: "gate-pending", Nodes: nodi,
			Edges: []dto.EdgeCreateDTO{
				{FromKey: "p", FromPort: "plan", ToKey: "g", ToPort: "in"},
				{FromKey: "g", FromPort: "pending", ToKey: "a", ToPort: "plan"},
			},
		})
		require.Error(t, err)
	})

	t.Run("dopo il gate il valore arriva", func(t *testing.T) {
		wf, err := service.Create(&dto.WorkflowCreateRequest{
			Name: "con-gate", Nodes: nodi,
			Edges: []dto.EdgeCreateDTO{
				{FromKey: "p", FromPort: "plan", ToKey: "g", ToPort: "in"},
				{FromKey: "g", FromPort: "approved", ToKey: "a", ToPort: "plan"},
			},
		})
		require.NoError(t, err)
		defer func() { _ = service.Delete(wf.ID) }()
		run, err := service.Run(context.Background(), wf.ID)
		require.NoError(t, err)
		assert.Equal(t, model.RunSuccess, run.Status, run.Error)
		assert.Equal(t, 1, eseguiti)
	})

	t.Run("fuori da un run il valore è rifiutato", func(t *testing.T) {
		prima := eseguiti
		_, err := registry.Execute(context.Background(), "azione-finta@so", plugincontract.Input{
			Data: map[string]any{"plan": map[string]any{"items": 1}},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), pluginhost.NodoApprovazione)
		assert.Equal(t, prima, eseguiti, "il plugin non deve partire")

		// Senza valore sulla porta il plugin gira (per esempio in dry run).
		_, err = registry.Execute(context.Background(), "azione-finta@so", plugincontract.Input{})
		assert.NoError(t, err)
	})
}
