package test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/flow"
)

func nodeIDs(wf *dto.WorkflowResponse) []uint {
	out := make([]uint, 0, len(wf.Nodes))
	for _, n := range wf.Nodes {
		out = append(out, n.ID)
	}
	return out
}

// TestWorkflowEnabledAPI cambia solo il flag: i nodi restano gli stessi e il
// cron rispetta il workflow disabilitato.
func TestWorkflowEnabledAPI(t *testing.T) {
	scan := &scanFinti{}
	router, db, registry := setupFindingsRouter(t, scan)

	w := call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{
		Name:  "en-workflow",
		Nodes: []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so", PosX: 10, PosY: 20}},
	}, nil)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var wf dto.WorkflowResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))
	service := flow.NewService(db, registry)
	t.Cleanup(func() { _ = service.Delete(wf.ID) })
	require.True(t, wf.Enabled)

	path := fmt.Sprintf("/api/workflows/%d/enabled", wf.ID)
	w = call(router, http.MethodPut, path, map[string]any{"enabled": false}, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var got dto.WorkflowResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	assert.False(t, got.Enabled)
	assert.Equal(t, nodeIDs(&wf), nodeIDs(&got), "il flag non ricrea i nodi")
	assert.Equal(t, wf.Name, got.Name)
	assert.Equal(t, 10, got.Nodes[0].PosX)

	// Il cron salta il workflow disabilitato.
	scheduler := flow.NewScheduler(db, service)
	trigger, err := scheduler.CreateTrigger(wf.ID, "@every 1h")
	require.NoError(t, err)
	require.NoError(t, scheduler.Fire(trigger.ID))
	runs, err := service.ListRuns(wf.ID)
	require.NoError(t, err)
	assert.Empty(t, runs, "un workflow disabilitato non parte dal cron")

	w = call(router, http.MethodPut, path, map[string]any{"enabled": true}, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NoError(t, scheduler.Fire(trigger.ID))
	runs, err = service.ListRuns(wf.ID)
	require.NoError(t, err)
	assert.Len(t, runs, 1, "riabilitato, il cron lo esegue")

	// Body non valido, ID non valido o inesistente.
	assert.Equal(t, http.StatusBadRequest, call(router, http.MethodPut, path, map[string]any{}, nil).Code)
	assert.Equal(t, http.StatusBadRequest, call(router, http.MethodPut, path, map[string]any{"enabled": "sì"}, nil).Code)
	assert.Equal(t, http.StatusBadRequest, call(router, http.MethodPut, "/api/workflows/x/enabled", map[string]any{"enabled": true}, nil).Code)
	assert.Equal(t, http.StatusNotFound, call(router, http.MethodPut, "/api/workflows/999999/enabled", map[string]any{"enabled": true}, nil).Code)
}

// TestWorkflowUpdateKeepsNodeIDs: i nodi rimandati con il loro ID vengono
// aggiornati sul posto, i nuovi creati, gli assenti cancellati; storico e
// finding restano legati ai nodi conservati.
func TestWorkflowUpdateKeepsNodeIDs(t *testing.T) {
	service := lifecycleService(t)
	db := apriDB(t)
	nodes, edges := twoNodeGraph()
	created, err := service.Create(&dto.WorkflowCreateRequest{Name: "ids", Nodes: nodes, Edges: edges})
	require.NoError(t, err)
	t.Cleanup(func() { _ = service.Delete(created.ID) })
	scanID, reportID := created.Nodes[0].ID, created.Nodes[1].ID

	run, err := service.Run(context.Background(), created.ID)
	require.NoError(t, err)

	// Il nodo nuovo viene prima nella richiesta: la risposta segue lo stesso
	// ordine. Il nodo report non c'è più.
	updated, err := service.Update(created.ID, &dto.WorkflowUpdateRequest{
		Name: "ids-2",
		Nodes: []dto.NodeCreateDTO{
			{Key: "nuovo", Name: "report 2", PluginID: "lc-report@so"},
			{ID: scanID, Key: "a", Name: "scan rinominato", PluginID: "lc-scan@so", Config: json.RawMessage(`{"x":1}`), PosX: 0, PosY: 300},
		},
		Edges: []dto.EdgeCreateDTO{{FromKey: "a", FromPort: "open_ports", ToKey: "nuovo", ToPort: "open_ports"}},
	})
	require.NoError(t, err)
	require.Len(t, updated.Nodes, 2)
	assert.Equal(t, scanID, updated.Nodes[1].ID, "il nodo rimandato con il suo ID lo conserva")
	assert.Equal(t, "scan rinominato", updated.Nodes[1].Name)
	assert.Equal(t, 300, updated.Nodes[1].PosY)
	assert.JSONEq(t, `{"x":1}`, string(updated.Nodes[1].Config))
	newID := updated.Nodes[0].ID
	assert.NotEqual(t, scanID, newID)
	assert.NotEqual(t, reportID, newID)
	require.Len(t, updated.Edges, 1)
	assert.Equal(t, scanID, updated.Edges[0].FromNodeID)
	assert.Equal(t, newID, updated.Edges[0].ToNodeID)

	var n int64
	db.Model(&model.Node{}).Where("id = ?", reportID).Count(&n)
	assert.Zero(t, n, "il nodo tolto dal grafo viene cancellato")
	db.Unscoped().Model(&model.Node{}).Where("workflow_id = ?", created.ID).Count(&n)
	assert.Equal(t, int64(2), n)

	// Lo storico del run precedente punta ancora a un nodo esistente.
	detail, err := service.GetRun(run.ID)
	require.NoError(t, err)
	var stillThere bool
	for _, nr := range detail.NodeRuns {
		if nr.NodeID == scanID {
			stillThere = true
		}
	}
	assert.True(t, stillThere)

	// Cambiare plugin a un nodo ne fa un nodo nuovo; un ID sconosciuto o
	// ripetuto non è un errore, il nodo viene creato.
	updated, err = service.Update(created.ID, &dto.WorkflowUpdateRequest{
		Name: "ids-3",
		Nodes: []dto.NodeCreateDTO{
			{ID: scanID, Key: "a", Name: "scan", PluginID: "lc-scan@so"},
			{ID: scanID, Key: "copia", Name: "scan copia", PluginID: "lc-scan@so"},
			{ID: newID, Key: "b", Name: "ora scan", PluginID: "lc-scan@so"},
			{ID: 987654321, Key: "c", Name: "ignoto", PluginID: "lc-report@so"},
		},
		Edges: []dto.EdgeCreateDTO{{FromKey: "a", FromPort: "open_ports", ToKey: "c", ToPort: "open_ports"}},
	})
	require.NoError(t, err)
	ids := nodeIDs(updated)
	require.Len(t, ids, 4)
	assert.Equal(t, scanID, ids[0])
	assert.NotEqual(t, scanID, ids[1], "ID ripetuto: nodo nuovo")
	assert.NotEqual(t, newID, ids[2], "plugin cambiato: nodo nuovo")
	assert.NotEqual(t, uint(987654321), ids[3])
	db.Model(&model.Node{}).Where("id = ?", newID).Count(&n)
	assert.Zero(t, n)

	// Client che non mandano ID: la topologia viene ricreata come sempre.
	plain, plainEdges := twoNodeGraph()
	updated, err = service.Update(created.ID, &dto.WorkflowUpdateRequest{Name: "ids-4", Nodes: plain, Edges: plainEdges})
	require.NoError(t, err)
	require.Len(t, updated.Nodes, 2)
	for _, id := range nodeIDs(updated) {
		assert.NotContains(t, ids, id)
	}
	assert.Equal(t, "lc-scan@so", updated.Nodes[0].PluginID)
	assert.Equal(t, "lc-report@so", updated.Nodes[1].PluginID)
	db.Unscoped().Model(&model.Node{}).Where("workflow_id = ?", created.ID).Count(&n)
	assert.Equal(t, int64(2), n)
}

// TestWorkflowUpdateKeepsFindingNode: un finding resta legato a un nodo che
// esiste ancora dopo il salvataggio del workflow.
func TestWorkflowUpdateKeepsFindingNode(t *testing.T) {
	scan := &scanFinti{}
	router, db, registry := setupFindingsRouter(t, scan)
	service := flow.NewService(db, registry)

	created, err := service.Create(&dto.WorkflowCreateRequest{
		Name:  "fn-workflow",
		Nodes: []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so"}},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = service.Delete(created.ID) })
	scan.set(false, fnd("10.7.0.1", "tcp/22", plugincontract.SeverityHigh, "SSH"))
	w := call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", created.ID), nil, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	w = call(router, http.MethodPut, fmt.Sprintf("/api/workflows/%d", created.ID), dto.WorkflowUpdateRequest{
		Name:  "fn-workflow",
		Nodes: []dto.NodeCreateDTO{{ID: created.Nodes[0].ID, Key: "n1", Name: "scan spostato", PluginID: "fd-scan@so", PosX: 99}},
	}, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var f model.Finding
	require.NoError(t, db.Where("workflow_id = ?", created.ID).First(&f).Error)
	assert.Equal(t, created.Nodes[0].ID, f.NodeID)
	var node model.Node
	require.NoError(t, db.First(&node, f.NodeID).Error, "il nodo del finding esiste ancora")
	assert.Equal(t, 99, node.PosX)
}
