package test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/findings"
	"go-va-continous-scanner/services/flow"
	"go-va-continous-scanner/services/slabreach"
)

func pagina(t *testing.T, router *gin.Engine, hdr map[string]string, query string) dto.FindingPage {
	t.Helper()
	w := call(router, http.MethodGet, "/api/findings?"+query, nil, hdr)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var page dto.FindingPage
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
	return page
}

func creaWorkflow(t *testing.T, router *gin.Engine, hdr map[string]string, req dto.WorkflowCreateRequest) dto.WorkflowResponse {
	t.Helper()
	w := call(router, http.MethodPost, "/api/workflows", req, hdr)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var wf dto.WorkflowResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))
	return wf
}

func eseguiWorkflow(t *testing.T, router *gin.Engine, hdr map[string]string, id uint) dto.RunResponse {
	t.Helper()
	w := call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", id), nil, hdr)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var r dto.RunResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &r))
	return r
}

// TestSLAAPI: politica letta da tutti e cambiata solo dall'admin; due_at,
// overdue e il filtro ?overdue=true nella lista; il contatore della
// dashboard; il nodo sla-breaches@builtin che apre e risolve i ritardi.
func TestSLAAPI(t *testing.T) {
	settingsEnv(t)
	t.Setenv("API_TOKEN", "sla-op")
	t.Setenv("ADMIN_TOKEN", "sla-adm")
	scan := &scanFinti{}
	router, db, registry := setupFindingsRouter(t, scan)
	svuotaSettings(db)
	db.Exec("DELETE FROM finding_events")
	db.Exec("DELETE FROM findings")
	op := map[string]string{"Authorization": "Bearer sla-op"}
	adm := map[string]string{"Authorization": "Bearer sla-adm"}

	// Politica: default, poi modifiche solo da admin.
	w := call(router, http.MethodGet, "/api/settings/sla", nil, op)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var pol struct {
		Policy  findings.SLA `json:"policy"`
		Default findings.SLA `json:"default"`
		Custom  bool         `json:"custom"`
		MaxDays int          `json:"max_days"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &pol))
	assert.Equal(t, findings.DefaultSLA(), pol.Policy)
	assert.False(t, pol.Custom)
	assert.Equal(t, findings.MaxGiorniSLA, pol.MaxDays)

	nuova := map[string]int{"critical": 5, "high": 20, "medium": 60, "low": 120, "info": 0}
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodPut, "/api/settings/sla", nuova, op).Code)
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodDelete, "/api/settings/sla", nil, op).Code)
	for nome, b := range map[string]any{
		"campo mancante":    map[string]int{"critical": 5, "high": 20, "medium": 60, "low": 120},
		"negativo":          map[string]int{"critical": -1, "high": 20, "medium": 60, "low": 120, "info": 0},
		"campo sconosciuto": map[string]any{"critical": 5, "high": 20, "medium": 60, "low": 120, "info": 0, "urgent": 1},
	} {
		w := call(router, http.MethodPut, "/api/settings/sla", b, adm)
		assert.Equal(t, http.StatusBadRequest, w.Code, "%s: %s", nome, w.Body.String())
	}
	w = call(router, http.MethodPut, "/api/settings/sla", nuova, adm)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &pol))
	assert.True(t, pol.Custom)
	assert.Equal(t, 5, pol.Policy.Critical)

	// Un workflow di scansione con due finding, uno dei quali vecchio.
	scanWf := creaWorkflow(t, router, op, dto.WorkflowCreateRequest{
		Name:  "sla-scan",
		Nodes: []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so"}},
	})
	t.Cleanup(func() { _ = flow.NewService(db, registry).Delete(scanWf.ID) })
	scan.set(false,
		fnd("10.7.0.1", "tcp/23", plugincontract.SeverityCritical, "Telnet esposto"),
		fnd("10.7.0.1", "tcp/80", plugincontract.SeverityHigh, "HTTP in chiaro"),
	)
	require.Equal(t, model.RunSuccess, eseguiWorkflow(t, router, op, scanWf.ID).Status)
	require.NoError(t, db.Model(&model.Finding{}).Where("finding_key = ?", "tcp/23").
		Update("first_seen", time.Now().UTC().AddDate(0, 0, -6)).Error)

	wfq := fmt.Sprintf("workflow_id=%d", scanWf.ID)
	tutti := pagina(t, router, op, wfq)
	require.Equal(t, int64(2), tutti.Total)
	for _, f := range tutti.Items {
		require.NotNil(t, f.DueAt, f.Key)
		assert.Equal(t, f.Key == "tcp/23", f.Overdue, f.Key)
	}
	late := pagina(t, router, op, wfq+"&overdue=true")
	require.Equal(t, int64(1), late.Total)
	assert.Equal(t, "tcp/23", late.Items[0].Key)
	assert.Equal(t, http.StatusBadRequest, call(router, http.MethodGet, "/api/findings?overdue=forse", nil, op).Code)

	w = call(router, http.MethodGet, "/api/dashboard/summary", nil, op)
	require.Equal(t, http.StatusOK, w.Code)
	var sum dto.DashboardSummary
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &sum))
	assert.Equal(t, int64(1), sum.OverdueTotal)

	// Il nodo compare fra i plugin e rifiuta una config sbagliata al salvataggio.
	w = call(router, http.MethodGet, "/api/plugins", nil, op)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"id":"`+slabreach.ID+`"`)
	w = call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{
		Name:  "sla-sbagliato",
		Nodes: []dto.NodeCreateDTO{{Key: "b", Name: "ritardi", PluginID: slabreach.ID, Config: json.RawMessage(`{"max_findings":99999}`)}},
	}, op)
	assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	// Il workflow dei ritardi: un finding sla-breach con l'impronta d'origine.
	slaWf := creaWorkflow(t, router, op, dto.WorkflowCreateRequest{
		Name:  "sla-ritardi",
		Nodes: []dto.NodeCreateDTO{{Key: "b", Name: "ritardi", PluginID: slabreach.ID, Config: json.RawMessage(fmt.Sprintf(`{"workflow_id":%d}`, scanWf.ID))}},
	})
	t.Cleanup(func() { _ = flow.NewService(db, registry).Delete(slaWf.ID) })
	r := eseguiWorkflow(t, router, op, slaWf.ID)
	require.Equal(t, model.RunSuccess, r.Status)
	slaq := fmt.Sprintf("workflow_id=%d", slaWf.ID)
	ritardi := pagina(t, router, op, slaq)
	require.Equal(t, int64(1), ritardi.Total)
	rit := ritardi.Items[0]
	assert.Equal(t, findings.KindSLA, rit.Kind)
	assert.Equal(t, late.Items[0].Fingerprint, rit.Key)
	assert.Equal(t, "critical", rit.Severity)
	assert.Nil(t, rit.DueAt, "un ritardo non ha a sua volta una scadenza")
	assert.Equal(t, int64(1), pagina(t, router, op, "overdue=true").Total, "i ritardi non contano fra i ritardi")

	// Corretto il telnet, la scansione lo risolve e il ritardo si chiude.
	scan.set(false, fnd("10.7.0.1", "tcp/80", plugincontract.SeverityHigh, "HTTP in chiaro"))
	require.Equal(t, model.RunSuccess, eseguiWorkflow(t, router, op, scanWf.ID).Status)
	require.Equal(t, model.RunSuccess, eseguiWorkflow(t, router, op, slaWf.ID).Status)
	assert.Equal(t, int64(0), pagina(t, router, op, slaq).Total)
	assert.Equal(t, int64(1), pagina(t, router, op, slaq+"&status=resolved").Total)

	// Ripristino: tornano i default.
	w = call(router, http.MethodDelete, "/api/settings/sla", nil, adm)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &pol))
	assert.False(t, pol.Custom)
	assert.Equal(t, findings.DefaultSLA(), pol.Policy)
}
