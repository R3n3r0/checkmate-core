package test

import (
	"context"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/assert"
)

// TestWorkflowRunHistory verifica che le esecuzioni siano elencabili e
// rileggibili nel dettaglio, e che la delete del workflow porti via lo storico.
func TestWorkflowRunHistory(t *testing.T) {
	service := lifecycleService(t)
	nodes, edges := twoNodeGraph()

	created, err := service.Create(&dto.WorkflowCreateRequest{Name: "lc-runs", Nodes: nodes, Edges: edges})
	assert.NoError(t, err)

	first, err := service.Run(context.Background(), created.ID)
	assert.NoError(t, err)
	_, err = service.Run(context.Background(), created.ID)
	assert.NoError(t, err)

	runs, err := service.ListRuns(created.ID)
	assert.NoError(t, err)
	assert.Len(t, runs, 2, "entrambe le esecuzioni devono comparire nello storico")
	assert.Equal(t, model.RunSuccess, runs[0].Status)

	detail, err := service.GetRun(first.ID)
	assert.NoError(t, err)
	assert.Equal(t, created.ID, detail.WorkflowID)
	assert.Len(t, detail.NodeRuns, 2)

	assert.NoError(t, service.Delete(created.ID))

	// Lo storico non deve restare orfano.
	db := apriDB(t)
	var runCount, nodeRunCount int64
	db.Model(&model.WorkflowRun{}).Where("workflow_id = ?", created.ID).Count(&runCount)
	db.Model(&model.NodeRun{}).Where("run_id = ?", first.ID).Count(&nodeRunCount)
	assert.Equal(t, int64(0), runCount)
	assert.Equal(t, int64(0), nodeRunCount)
}
