package test

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/flow"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFindingsAPI percorre il ciclo di vita dei finding attraverso l'API:
// run manuali, run fallito, run del cron, lista, dettaglio, eventi, export e
// riepilogo.
func TestFindingsAPI(t *testing.T) {
	scan := &scanFinti{}
	router, db, registry := setupFindingsRouter(t, scan)
	db.Exec("DELETE FROM finding_events")
	db.Exec("DELETE FROM findings")

	w := call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{
		Name:  "fd-workflow",
		Nodes: []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so"}},
	}, nil)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var wf dto.WorkflowResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))
	t.Cleanup(func() { _ = flow.NewService(db, registry).Delete(wf.ID) })
	wfq := fmt.Sprintf("workflow_id=%d", wf.ID)
	run := func(want model.RunStatus) uint {
		t.Helper()
		w := call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var r dto.RunResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &r))
		require.Equal(t, want, r.Status)
		return r.ID
	}
	start := time.Now().UTC().Add(-time.Second)

	// Run 1: due finding nuovi, uno con un titolo che in un foglio di calcolo
	// diventerebbe una formula.
	scan.set(false,
		fnd("10.9.0.1", "tcp/22", plugincontract.SeverityHigh, "SSH vecchio"),
		fnd("10.9.0.1", "tcp/23", plugincontract.SeverityMedium, "=HYPERLINK(\"http://evil\")"),
	)
	run1 := run(model.RunSuccess)
	page := listFindings(t, router, wfq)
	require.Equal(t, int64(2), page.Total)
	ssh := page.Items[0]
	assert.Equal(t, "tcp/22", ssh.Key, "prima il più grave")
	assert.Equal(t, model.FindingOpen, ssh.Status)
	assert.Equal(t, run1, ssh.LastRunID)
	assert.Equal(t, "SSH-2.0", ssh.Evidence["banner"])
	assert.Equal(t, []string{"https://example.org"}, ssh.References)
	assert.Equal(t, fnd("10.9.0.1", "tcp/22", "", "").Fingerprint(), ssh.Fingerprint)
	assert.Nil(t, ssh.ResolvedAt)

	// Run 2: tcp/22 diventa critico, tcp/23 sparisce.
	scan.set(false, fnd("10.9.0.1", "tcp/22", plugincontract.SeverityCritical, "SSH vecchio"))
	run(model.RunSuccess)
	assert.Equal(t, int64(1), listFindings(t, router, wfq).Total)
	resolved := listFindings(t, router, wfq+"&status=resolved")
	require.Equal(t, int64(1), resolved.Total)
	assert.Equal(t, "tcp/23", resolved.Items[0].Key)
	assert.NotNil(t, resolved.Items[0].ResolvedAt)

	// Run 3 fallito: niente viene risolto.
	scan.set(true)
	run(model.RunFailed)
	assert.Equal(t, int64(1), listFindings(t, router, wfq).Total, "un run fallito non risolve")

	// Run 4, dal cron: tcp/23 ricompare e viene riaperto.
	scan.set(false,
		fnd("10.9.0.1", "tcp/22", plugincontract.SeverityCritical, "SSH vecchio"),
		fnd("10.9.0.1", "tcp/23", plugincontract.SeverityMedium, "=HYPERLINK(\"http://evil\")"),
	)
	scheduler := flow.NewScheduler(db, flow.NewService(db, registry))
	trigger, err := scheduler.CreateTrigger(wf.ID, "@every 1h")
	require.NoError(t, err)
	require.NoError(t, scheduler.Fire(trigger.ID))
	assert.Equal(t, int64(2), listFindings(t, router, wfq).Total, "il run del cron deve salvare i finding")

	// Filtri.
	assert.Equal(t, int64(1), listFindings(t, router, wfq+"&severity=critical").Total)
	assert.Equal(t, int64(2), listFindings(t, router, wfq+"&status=all&asset=10.9.0.1&kind=open-port").Total)
	assert.Equal(t, int64(1), listFindings(t, router, wfq+"&search=hyperlink").Total)
	assert.Equal(t, http.StatusBadRequest, call(router, http.MethodGet, "/api/findings?status=boh", nil, nil).Code)

	// Dettaglio con storia: new, changed.
	w = call(router, http.MethodGet, fmt.Sprintf("/api/findings/%d", ssh.ID), nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	var detail dto.FindingDetailDTO
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &detail))
	require.Len(t, detail.Events, 2)
	assert.Equal(t, model.FindingEventChanged, detail.Events[0].Type)
	assert.Equal(t, "critical", detail.Events[0].Severity)
	assert.Equal(t, model.FindingEventNew, detail.Events[1].Type)
	assert.Equal(t, http.StatusNotFound, call(router, http.MethodGet, "/api/findings/999999999", nil, nil).Code)
	assert.Equal(t, http.StatusBadRequest, call(router, http.MethodGet, "/api/findings/abc", nil, nil).Code)

	// Eventi: /events non deve finire in /:id.
	w = call(router, http.MethodGet, "/api/findings/events?"+wfq+"&since="+start.Format(time.RFC3339), nil, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var events []dto.FindingEventDTO
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &events))
	types := []model.FindingEventType{}
	for _, e := range events {
		types = append(types, e.Type)
	}
	assert.Equal(t, []model.FindingEventType{model.FindingEventReopened, model.FindingEventResolved,
		model.FindingEventChanged, model.FindingEventNew, model.FindingEventNew}, types, "dal più recente")
	w = call(router, http.MethodGet, "/api/findings/events?limit=1", nil, nil)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &events))
	assert.Len(t, events, 1)
	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	w = call(router, http.MethodGet, "/api/findings/events?since="+future, nil, nil)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &events))
	assert.Empty(t, events)
	assert.Equal(t, http.StatusBadRequest, call(router, http.MethodGet, "/api/findings/events?since=ieri", nil, nil).Code)

	// Export CSV: intestazione, righe, formula neutralizzata.
	w = call(router, http.MethodGet, "/api/findings/export.csv?"+wfq, nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	assert.True(t, strings.HasPrefix(w.Header().Get("Content-Type"), "text/csv"))
	rows, err := csv.NewReader(w.Body).ReadAll()
	require.NoError(t, err)
	require.Len(t, rows, 3)
	assert.Equal(t, "id", rows[0][0])
	assert.Equal(t, "'=HYPERLINK(\"http://evil\")", rows[2][7], "la formula deve arrivare come testo")

	// Riepilogo: solo i finding di questo test, puliti all'inizio.
	w = call(router, http.MethodGet, "/api/dashboard/summary", nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	var sum dto.DashboardSummary
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &sum))
	assert.Equal(t, int64(2), sum.OpenTotal)
	assert.Equal(t, int64(1), sum.OpenBySeverity["critical"])
	assert.Equal(t, int64(1), sum.OpenBySeverity["medium"])
	assert.Contains(t, sum.OpenBySeverity, "info")
	assert.Equal(t, int64(1), sum.Assets)
	assert.Equal(t, int64(2), sum.NewLast24h)
	assert.Equal(t, int64(1), sum.ResolvedLast24h)
	require.Len(t, sum.TopAssets, 1)
	assert.Equal(t, dto.AssetSummary{Asset: "10.9.0.1", Open: 2, MaxSeverity: "critical", Endpoints: 1, Tags: []string{}}, sum.TopAssets[0])
	require.NotEmpty(t, sum.RecentRuns)
	assert.Equal(t, "fd-workflow", sum.RecentRuns[0].WorkflowName)
	assert.Equal(t, model.RunSuccess, sum.RecentRuns[0].Status)
	assert.Equal(t, 1, sum.Plugins)
	var hosts, workflows int64
	db.Model(&model.Host{}).Count(&hosts)
	db.Model(&model.Workflow{}).Count(&workflows)
	assert.Equal(t, hosts, sum.Hosts)
	assert.Equal(t, workflows, sum.Workflows)

	// Metriche.
	w = call(router, http.MethodGet, "/api/metrics", nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	assert.True(t, strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain; version=0.0.4"))
	body := w.Body.String()
	assert.Contains(t, body, `checkmate_findings_open{severity="critical"} 1`)
	assert.Contains(t, body, `checkmate_findings_open{severity="low"} 0`)
	assert.Contains(t, body, `checkmate_workflow_runs_total{status="FAILED"}`)
	assert.Contains(t, body, "checkmate_plugins_loaded 1\n")

	// La cancellazione del workflow porta via i suoi finding.
	require.NoError(t, flow.NewService(db, registry).Delete(wf.ID))
	var left int64
	db.Model(&model.Finding{}).Where("workflow_id = ?", wf.ID).Count(&left)
	assert.Zero(t, left)
	db.Model(&model.FindingEvent{}).Where("workflow_id = ?", wf.ID).Count(&left)
	assert.Zero(t, left)
}
