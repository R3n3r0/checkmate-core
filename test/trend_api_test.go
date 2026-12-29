package test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/findingsreport"
	"go-va-continous-scanner/services/flow"
)

// TestTrendEReportPianificato: GET /api/findings/trend su SQLite (aperti
// ricostruiti giorno per giorno, filtri, limiti) e il nodo
// findings-report@builtin eseguito in un workflow vero.
func TestTrendEReportPianificato(t *testing.T) {
	settingsEnv(t)
	t.Setenv("API_TOKEN", "trend-op")
	scan := &scanFinti{}
	router, db, registry := setupFindingsRouter(t, scan)
	svuotaSettings(db)
	db.Exec("DELETE FROM finding_events")
	db.Exec("DELETE FROM findings")
	op := map[string]string{"Authorization": "Bearer trend-op"}

	scanWf := creaWorkflow(t, router, op, dto.WorkflowCreateRequest{
		Name:  "trend-scan",
		Nodes: []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so"}},
	})
	t.Cleanup(func() { _ = flow.NewService(db, registry).Delete(scanWf.ID) })
	scan.set(false,
		fnd("10.8.0.1", "tcp/23", plugincontract.SeverityCritical, "Telnet esposto"),
		fnd("10.8.0.1", "tcp/80", plugincontract.SeverityHigh, "HTTP in chiaro"),
		fnd("10.8.0.2", "tcp/22", plugincontract.SeverityLow, "SSH"),
	)
	require.Equal(t, model.RunSuccess, eseguiWorkflow(t, router, op, scanWf.ID).Status)
	// telnet aperto da 10 giorni; http aperto da 5 giorni e risolto 2 giorni fa.
	oggi := time.Now().UTC().Truncate(24 * time.Hour)
	require.NoError(t, db.Model(&model.Finding{}).Where("finding_key = ?", "tcp/23").
		Update("first_seen", oggi.AddDate(0, 0, -10)).Error)
	risolto := oggi.AddDate(0, 0, -2).Add(12 * time.Hour)
	require.NoError(t, db.Model(&model.Finding{}).Where("finding_key = ?", "tcp/80").
		Updates(map[string]any{"first_seen": oggi.AddDate(0, 0, -5), "status": model.FindingResolved, "resolved_at": risolto}).Error)

	trend := func(q string) dto.FindingTrend {
		t.Helper()
		w := call(router, http.MethodGet, fmt.Sprintf("/api/findings/trend?workflow_id=%d&%s", scanWf.ID, q), nil, op)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var tr dto.FindingTrend
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &tr))
		return tr
	}
	tr := trend("days=7")
	require.Len(t, tr.Points, 8)
	assert.Equal(t, oggi.AddDate(0, 0, -7).Format("2006-01-02"), tr.Points[0].Date)
	assert.Equal(t, oggi.Format("2006-01-02"), tr.Points[7].Date)
	assert.NotEmpty(t, tr.Approximation)
	// 7 giorni fa: solo telnet. Da 5 a 3 giorni fa anche http. Oggi telnet e ssh.
	assert.Equal(t, int64(1), tr.Points[0].Total)
	assert.Equal(t, int64(2), tr.Points[2].Total, "5 giorni fa")
	assert.Equal(t, int64(1), tr.Points[2].BySeverity["high"])
	assert.Equal(t, int64(0), tr.Points[5].BySeverity["high"], "risolto 2 giorni fa")
	assert.Equal(t, int64(2), tr.Points[7].Total)
	assert.Equal(t, int64(1), tr.Points[7].BySeverity["low"])

	// Filtri della lista; status non conta, days oltre il massimo si riduce.
	tr = trend("days=7&severity=high&status=resolved")
	assert.Equal(t, int64(1), tr.Points[7].Total)
	assert.Equal(t, 30, trend("").Days)
	assert.Equal(t, 365, trend("days=1000").Days)
	for _, q := range []string{"days=0", "days=-3", "days=tre", "severity=grave"} {
		w := call(router, http.MethodGet, "/api/findings/trend?"+q, nil, op)
		assert.Equal(t, http.StatusBadRequest, w.Code, q)
	}

	// Il nodo findings-report in un workflow: riepilogo, HTML e PDF dallo
	// storico, nessun finding suo.
	w := call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{
		Name:  "report-sbagliato",
		Nodes: []dto.NodeCreateDTO{{Key: "r", Name: "report", PluginID: findingsreport.ID, Config: json.RawMessage(`{"attachment":"exe"}`)}},
	}, op)
	assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	repWf := creaWorkflow(t, router, op, dto.WorkflowCreateRequest{
		Name: "report-settimanale",
		Nodes: []dto.NodeCreateDTO{{Key: "r", Name: "report", PluginID: findingsreport.ID,
			Config: json.RawMessage(fmt.Sprintf(`{"title":"Settimanale","workflow_ids":[%d],"include_resolved_days":7}`, scanWf.ID))}},
	})
	t.Cleanup(func() { _ = flow.NewService(db, registry).Delete(repWf.ID) })
	r := eseguiWorkflow(t, router, op, repWf.ID)
	require.Equal(t, model.RunSuccess, r.Status, r.Error)
	require.Len(t, r.NodeRuns, 1)
	var out plugincontract.Output
	require.NoError(t, json.Unmarshal(r.NodeRuns[0].Output, &out))
	md, _ := out.Data[findingsreport.PortReport].(string)
	assert.Contains(t, md, "**2 finding aperti** (+1 rispetto a 7 giorni fa, quando erano 1)")
	assert.Contains(t, md, "Telnet esposto")
	res := out.Data[findingsreport.PortResult].(map[string]any)
	assert.Equal(t, float64(3), res["report_total"], "aperti più il risolto degli ultimi 7 giorni")
	assert.Contains(t, out.Data[findingsreport.PortHTML], "Settimanale")
	all := out.Data[findingsreport.PortAttachment].(map[string]any)
	pdf, err := base64.StdEncoding.DecodeString(all["base64"].(string))
	require.NoError(t, err)
	assert.True(t, bytes.HasPrefix(pdf, []byte("%PDF-")))
	assert.Equal(t, "application/pdf", all["content_type"])
	assert.Equal(t, int64(0), pagina(t, router, op, fmt.Sprintf("workflow_id=%d&status=all", repWf.ID)).Total, "il report non crea finding")
}
