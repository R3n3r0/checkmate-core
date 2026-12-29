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

// lifecycleRegistry registra due plugin fake collegabili fra loro.
func lifecycleRegistry() *pluginhost.Registry {
	registry := pluginhost.NewRegistry()
	_, _ = registry.Register(&fakeRunner{
		manifest: plugincontract.Manifest{Name: "lc-scan", APIVersion: plugincontract.APIVersion,
			Outputs: []plugincontract.Port{{Name: "open_ports", Type: "portlist"}}},
		execFn: func(in plugincontract.Input) (plugincontract.Output, error) {
			return plugincontract.Output{Data: map[string]any{"open_ports": []int{80}}}, nil
		},
	})
	_, _ = registry.Register(&fakeRunner{
		manifest: plugincontract.Manifest{Name: "lc-report", APIVersion: plugincontract.APIVersion,
			Inputs: []plugincontract.Port{{Name: "open_ports", Type: "portlist"}}},
		execFn: func(in plugincontract.Input) (plugincontract.Output, error) {
			return plugincontract.Output{Data: map[string]any{"ok": true}}, nil
		},
	})
	return registry
}

func lifecycleService(t *testing.T) *flow.Service {
	t.Helper()
	logger.InitLogger()
	db := apriDB(t)
	assert.NoError(t, db.AutoMigrate(&model.Workflow{}, &model.Node{}, &model.Edge{},
		&model.WorkflowRun{}, &model.NodeRun{}, &model.Finding{}, &model.FindingEvent{}, &model.Trigger{}, &model.TriggerAssetRun{}, &model.TriggerLease{}, &model.WorkflowRevision{}, &model.PluginState{}))
	return flow.NewService(db, lifecycleRegistry())
}

func twoNodeGraph() ([]dto.NodeCreateDTO, []dto.EdgeCreateDTO) {
	return []dto.NodeCreateDTO{
			{Key: "a", Name: "scan", PluginID: "lc-scan@so"},
			{Key: "b", Name: "report", PluginID: "lc-report@so"},
		}, []dto.EdgeCreateDTO{
			{FromKey: "a", FromPort: "open_ports", ToKey: "b", ToPort: "open_ports"},
		}
}

// TestWorkflowListAndDelete verifica che un workflow salvato compaia nella lista
// e che la delete lo rimuova insieme alla sua topologia: senza questo, la
// console non può offrire "apri flow" né ripulire i flow di scarto.
func TestWorkflowListAndDelete(t *testing.T) {
	service := lifecycleService(t)
	nodes, edges := twoNodeGraph()

	created, err := service.Create(&dto.WorkflowCreateRequest{Name: "lc-list", Nodes: nodes, Edges: edges})
	assert.NoError(t, err)

	list, err := service.List()
	assert.NoError(t, err)
	var found *dto.WorkflowSummary
	for i := range list {
		if list[i].ID == created.ID {
			found = &list[i]
			break
		}
	}
	assert.NotNil(t, found, "il workflow salvato deve comparire nella lista")
	assert.Equal(t, "lc-list", found.Name)
	assert.Equal(t, 2, found.NodeCount)

	assert.NoError(t, service.Delete(created.ID))

	_, err = service.Get(created.ID)
	assert.Error(t, err, "dopo la delete il workflow non deve essere leggibile")

	// La topologia non deve restare orfana nel database.
	db := apriDB(t)
	var nodeCount, edgeCount int64
	db.Model(&model.Node{}).Where("workflow_id = ?", created.ID).Count(&nodeCount)
	db.Model(&model.Edge{}).Where("workflow_id = ?", created.ID).Count(&edgeCount)
	assert.Equal(t, int64(0), nodeCount)
	assert.Equal(t, int64(0), edgeCount)
}

// TestWorkflowUpdateReplacesGraph verifica che l'update sostituisca la topologia
// in blocco, senza lasciare i vecchi nodi a sporcare il grafo.
func TestWorkflowUpdateReplacesGraph(t *testing.T) {
	service := lifecycleService(t)
	nodes, edges := twoNodeGraph()

	created, err := service.Create(&dto.WorkflowCreateRequest{Name: "lc-update", Nodes: nodes, Edges: edges})
	assert.NoError(t, err)

	// Nuova topologia: un solo nodo, nessun edge.
	updated, err := service.Update(created.ID, &dto.WorkflowUpdateRequest{
		Name:  "lc-update-rinominato",
		Nodes: []dto.NodeCreateDTO{{Key: "solo", Name: "solo scan", PluginID: "lc-scan@so"}},
	})
	assert.NoError(t, err)
	assert.Equal(t, "lc-update-rinominato", updated.Name)
	assert.Len(t, updated.Nodes, 1)
	assert.Len(t, updated.Edges, 0)

	// I nodi rimpiazzati non devono sopravvivere al soft-delete.
	db := apriDB(t)
	var nodeCount int64
	db.Model(&model.Node{}).Where("workflow_id = ?", created.ID).Count(&nodeCount)
	assert.Equal(t, int64(1), nodeCount, "l'update deve lasciare esattamente i nodi nuovi")

	assert.NoError(t, service.Delete(created.ID))
}

// TestWorkflowUpdateRejectsInvalidGraph verifica che l'update applichi le stesse
// regole di validazione della create: un grafo incoerente non deve sostituire
// una topologia valida già salvata.
func TestWorkflowUpdateRejectsInvalidGraph(t *testing.T) {
	service := lifecycleService(t)
	nodes, edges := twoNodeGraph()

	created, err := service.Create(&dto.WorkflowCreateRequest{Name: "lc-invalid", Nodes: nodes, Edges: edges})
	assert.NoError(t, err)

	_, err = service.Update(created.ID, &dto.WorkflowUpdateRequest{
		Name:  "rotto",
		Nodes: []dto.NodeCreateDTO{{Key: "a", Name: "ignoto", PluginID: "plugin-inesistente@so"}},
	})
	assert.Error(t, err, "un nodo con plugin non caricato deve essere rifiutato")

	// Il workflow deve essere rimasto quello di prima.
	current, err := service.Get(created.ID)
	assert.NoError(t, err)
	assert.Equal(t, "lc-invalid", current.Name)
	assert.Len(t, current.Nodes, 2)

	assert.NoError(t, service.Delete(created.ID))
}
