package test

import (
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/flow"

	"github.com/stretchr/testify/assert"
)

// TestPorteObbligatorie verifica che un nodo con un ingresso dichiarato
// obbligatorio non possa restare scollegato: il workflow viene rifiutato alla
// creazione, invece di fallire a metà esecuzione.
func TestPorteObbligatorie(t *testing.T) {
	logger.InitLogger()
	db := apriDB(t)
	assert.NoError(t, db.AutoMigrate(&model.Workflow{}, &model.Node{}, &model.Edge{},
		&model.WorkflowRun{}, &model.NodeRun{}, &model.Finding{}, &model.FindingEvent{}, &model.Trigger{}, &model.PluginState{}))

	registry := pluginhost.NewRegistry()
	_, _ = registry.Register(&fakeRunner{
		manifest: plugincontract.Manifest{Name: "sorgente", APIVersion: plugincontract.APIVersion,
			Outputs: []plugincontract.Port{{Name: "out", Type: "portlist"}}},
		execFn: func(in plugincontract.Input) (plugincontract.Output, error) {
			return plugincontract.Output{Data: map[string]any{"out": []int{80}}}, nil
		},
	})
	// Questo nodo non può funzionare senza il dato a monte.
	_, _ = registry.Register(&fakeRunner{
		manifest: plugincontract.Manifest{Name: "esigente", APIVersion: plugincontract.APIVersion,
			Inputs: []plugincontract.Port{{Name: "in", Type: "portlist", Required: true}}},
		execFn: func(in plugincontract.Input) (plugincontract.Output, error) {
			return plugincontract.Output{}, nil
		},
	})

	service := flow.NewService(db, registry)

	t.Run("ingresso obbligatorio scollegato", func(t *testing.T) {
		_, err := service.Create(&dto.WorkflowCreateRequest{
			Name:  "incompleto",
			Nodes: []dto.NodeCreateDTO{{Key: "b", Name: "nodo esigente", PluginID: "esigente@so"}},
		})
		assert.Error(t, err, "un ingresso obbligatorio scollegato deve bloccare la creazione")
		assert.Contains(t, err.Error(), "nodo esigente", "l'errore deve indicare quale nodo")
		assert.Contains(t, err.Error(), "in", "l'errore deve indicare quale porta")

		var count int64
		db.Model(&model.Workflow{}).Where("name = ?", "incompleto").Count(&count)
		assert.Equal(t, int64(0), count, "niente deve essere persistito")
	})

	t.Run("ingresso obbligatorio collegato", func(t *testing.T) {
		created, err := service.Create(&dto.WorkflowCreateRequest{
			Name: "completo",
			Nodes: []dto.NodeCreateDTO{
				{Key: "a", Name: "sorgente", PluginID: "sorgente@so"},
				{Key: "b", Name: "esigente", PluginID: "esigente@so"},
			},
			Edges: []dto.EdgeCreateDTO{{FromKey: "a", FromPort: "out", ToKey: "b", ToPort: "in"}},
		})
		assert.NoError(t, err)
		if created != nil {
			assert.NoError(t, service.Delete(created.ID))
		}
	})
}
