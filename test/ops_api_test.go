package test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/backup"
	"go-va-continous-scanner/services/flow"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// TestMetricsEndpoint: GET /metrics fuori da /api, protetta da METRICS_TOKEN
// (o dagli altri token), con le metriche di processo aggiornate dai run.
func TestMetricsEndpoint(t *testing.T) {
	t.Setenv("API_TOKEN", "ops-op")
	t.Setenv("ADMIN_TOKEN", "ops-adm")
	t.Setenv("METRICS_TOKEN", "ops-prom")
	scan := &scanFinti{}
	router, db, registry := setupFindingsRouter(t, scan)
	op := map[string]string{"Authorization": "Bearer ops-op"}

	w := call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{
		Name: "ops-metriche", Nodes: []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so"}},
	}, op)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var wf dto.WorkflowResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))
	t.Cleanup(func() { _ = flow.NewService(db, registry).Delete(wf.ID) })
	scan.set(false, fnd("10.8.0.1", "tcp/22", plugincontract.SeverityHigh, "SSH"))
	require.Equal(t, http.StatusOK, call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, op).Code)
	scan.set(true)
	require.Equal(t, http.StatusOK, call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, op).Code)

	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodGet, "/metrics", nil, nil).Code)
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodGet, "/api/metrics", nil,
		map[string]string{"Authorization": "Bearer ops-prom"}).Code, "METRICS_TOKEN non apre /api")
	assert.Equal(t, http.StatusOK, call(router, http.MethodGet, "/metrics", nil, op).Code)

	w = call(router, http.MethodGet, "/metrics", nil, map[string]string{"Authorization": "Bearer ops-prom"})
	require.Equal(t, http.StatusOK, w.Code)
	assert.True(t, strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain; version=0.0.4"))
	body := w.Body.String()
	for _, atteso := range []string{
		`checkmate_runs_finished_total{status="SUCCESS",trigger="manual"}`,
		`checkmate_runs_finished_total{status="FAILED",trigger="manual"}`,
		`checkmate_run_duration_seconds_bucket{status="SUCCESS",le="+Inf"}`,
		`checkmate_node_executions_total{plugin="fd-scan@so",status="SUCCESS"}`,
		`checkmate_node_executions_total{plugin="fd-scan@so",status="FAILED"}`,
		`checkmate_http_requests_total{method="POST",route="/api/workflows/:id/run",status="200"}`,
		`checkmate_http_requests_total{method="GET",route="/metrics",status="401"}`,
		`checkmate_http_request_duration_seconds_count{method="POST",route="/api/workflows/:id/run"}`,
		`checkmate_findings_open{severity="high"}`,
		`checkmate_workflow_runs_total{status="FAILED"}`,
		"# TYPE checkmate_plugin_sandbox_failures_total counter",
		"checkmate_plugins_loaded 1\n",
	} {
		assert.Contains(t, body, atteso)
	}
	assert.NotContains(t, body, fmt.Sprintf("/api/workflows/%d/run", wf.ID), "mai percorsi grezzi nelle label")
	assert.NotContains(t, body, "ops-prom")
}

// TestBackupAPI: GET /api/admin/backup è solo per l'amministratore, finisce
// nell'audit log e produce un file che si ripristina.
func TestBackupAPI(t *testing.T) {
	t.Setenv("API_TOKEN", "bk-op")
	t.Setenv("ADMIN_TOKEN", "bk-adm")
	router, db, registry := setupFindingsRouter(t, &scanFinti{})
	adm := map[string]string{"Authorization": "Bearer bk-adm"}

	w := call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{
		Name: "bk-workflow", Nodes: []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so"}},
	}, adm)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var wf dto.WorkflowResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))
	t.Cleanup(func() { _ = flow.NewService(db, registry).Delete(wf.ID) })

	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodGet, "/api/admin/backup", nil, nil).Code)
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodGet, "/api/admin/backup", nil,
		map[string]string{"Authorization": "Bearer bk-op"}).Code, "l'operatore non scarica il backup")
	assert.Equal(t, http.StatusBadRequest, call(router, http.MethodGet, "/api/admin/backup?runs=forse", nil, adm).Code)

	w = call(router, http.MethodGet, "/api/admin/backup?runs=true&audit=1", nil, adm)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "application/gzip", w.Header().Get("Content-Type"))
	assert.Contains(t, w.Header().Get("Content-Disposition"), `attachment; filename="checkmate-backup-`)
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))

	var ultimi []model.AuditEvent
	require.NoError(t, db.Where("path = ?", "/api/admin/backup").Order("id desc").Limit(4).Find(&ultimi).Error)
	require.NotEmpty(t, ultimi)
	assert.Equal(t, http.StatusOK, ultimi[0].Status, "il backup riuscito è nell'audit log")
	assert.Equal(t, model.RoleAdmin, ultimi[0].Role)
	assert.Equal(t, http.MethodGet, ultimi[0].Method)

	dst, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "ripristino.db")), &gorm.Config{Logger: gormlogger.Discard})
	require.NoError(t, err)
	rie, err := backup.Ripristina(context.Background(), dst, bytes.NewReader(w.Body.Bytes()), backup.OpzioniRipristino{})
	require.NoError(t, err)
	assert.Contains(t, rie.Tabelle, "workflow_runs")
	assert.Contains(t, rie.Tabelle, "audit_events")
	var n int64
	dst.Model(&model.Workflow{}).Where("name = ?", "bk-workflow").Count(&n)
	assert.EqualValues(t, 1, n)
}
