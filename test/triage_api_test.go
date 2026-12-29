package test

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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

// TestTriageAPI percorre il triage attraverso l'API, su qualunque database
// (DB_TYPE): PATCH, validazione, filtri, commenti, storia, modifica in
// blocco, dashboard, CSV e report.
func TestTriageAPI(t *testing.T) {
	scan := &scanFinti{}
	router, db, registry := setupFindingsRouter(t, scan)
	db.Exec("DELETE FROM finding_triage_events")
	db.Exec("DELETE FROM finding_comments")
	db.Exec("DELETE FROM finding_events")
	db.Exec("DELETE FROM findings")

	w := call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{
		Name:  "triage-workflow",
		Nodes: []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so"}},
	}, nil)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var wf dto.WorkflowResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))
	t.Cleanup(func() { _ = flow.NewService(db, registry).Delete(wf.ID) })
	wfq := fmt.Sprintf("workflow_id=%d", wf.ID)
	scan.set(false,
		fnd("10.8.0.1", "tcp/23", plugincontract.SeverityCritical, "telnet"),
		fnd("10.8.0.1", "tcp/21", plugincontract.SeverityHigh, "ftp"),
		fnd("10.8.0.2", "tcp/80", plugincontract.SeverityMedium, "http"),
	)
	w = call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	page := listFindings(t, router, wfq)
	require.Equal(t, int64(3), page.Total)
	ids := map[string]uint{}
	for _, it := range page.Items {
		ids[it.Key] = it.ID
		assert.Equal(t, model.TriageNone, it.TriageState)
	}
	patch := func(key string, body any) *httptest.ResponseRecorder {
		return call(router, http.MethodPatch, fmt.Sprintf("/api/findings/%d/triage", ids[key]), body, nil)
	}

	// Validazione.
	for name, body := range map[string]any{
		"vuoto":             map[string]any{},
		"campo sconosciuto": map[string]any{"state": "acknowledged", "stato": "x"},
		"stato sconosciuto": map[string]any{"state": "ignorato"},
		"fp senza motivo":   map[string]any{"state": "false_positive"},
		"ar senza scadenza": map[string]any{"state": "accepted_risk", "reason": "x"},
		"ar oltre un anno":  map[string]any{"state": "accepted_risk", "reason": "x", "expires_at": time.Now().AddDate(1, 0, 2).Format("2006-01-02")},
	} {
		w := patch("tcp/23", body)
		assert.Equal(t, http.StatusBadRequest, w.Code, "%s: %s", name, w.Body.String())
	}
	assert.Equal(t, http.StatusBadRequest, patch("tcp/23", nil).Code, "body mancante")
	assert.Equal(t, http.StatusNotFound, call(router, http.MethodPatch, "/api/findings/999999/triage", map[string]any{"state": "acknowledged"}, nil).Code)
	assert.Equal(t, http.StatusBadRequest, call(router, http.MethodPatch, "/api/findings/abc/triage", map[string]any{"state": "acknowledged"}, nil).Code)

	// Falso positivo, rischio accettato, presa in carico.
	w = patch("tcp/23", map[string]any{"state": "false_positive", "reason": "honeypot", "assignee": "team-rete"})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	d := decodeDetail(t, w.Body.Bytes())
	assert.Equal(t, model.TriageFalsePositive, d.TriageState)
	assert.Equal(t, "team-rete", d.Assignee)
	assert.NotEmpty(t, d.TriageUpdatedBy)
	assert.NotNil(t, d.TriageUpdatedAt)
	scade := time.Now().UTC().AddDate(0, 0, 20).Format("2006-01-02")
	w = patch("tcp/21", map[string]any{"state": "accepted_risk", "reason": "rete isolata", "expires_at": scade})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, scade, decodeDetail(t, w.Body.Bytes()).TriageExpiresAt.Format("2006-01-02"))
	w = patch("tcp/80", map[string]any{"state": "acknowledged"})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	// Filtri.
	assert.Equal(t, int64(1), listFindings(t, router, wfq+"&triage=active").Total)
	assert.Equal(t, int64(2), listFindings(t, router, wfq+"&triage=suppressed").Total)
	assert.Equal(t, int64(1), listFindings(t, router, wfq+"&triage=accepted_risk").Total)
	assert.Equal(t, int64(1), listFindings(t, router, wfq+"&assignee=team-rete").Total)
	assert.Equal(t, int64(2), listFindings(t, router, wfq+"&assignee=-").Total)
	assert.Equal(t, int64(1), listFindings(t, router, wfq+"&expires_within=30").Total)
	assert.Equal(t, int64(3), listFindings(t, router, wfq).Total, "senza filtro triage ci sono tutti")
	assert.Equal(t, http.StatusBadRequest, call(router, http.MethodGet, "/api/findings?triage=boh", nil, nil).Code)
	assert.Equal(t, http.StatusBadRequest, call(router, http.MethodGet, "/api/findings?expires_within=400", nil, nil).Code)

	// Raggruppamento per host: i conteggi per triage.
	w = call(router, http.MethodGet, "/api/findings/hosts?"+wfq, nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	var hp dto.HostPage
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &hp))
	require.Len(t, hp.Items, 2)
	assert.Equal(t, "10.8.0.1", hp.Items[0].Host)
	assert.Equal(t, int64(1), hp.Items[0].ByTriage["false_positive"])
	assert.Equal(t, int64(1), hp.Items[0].ByTriage["accepted_risk"])
	assert.Equal(t, int64(0), hp.Items[0].ByTriage["none"])

	// Dashboard: gli aperti non contano rischi accettati e falsi positivi.
	w = call(router, http.MethodGet, "/api/dashboard/summary", nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	var sum dto.DashboardSummary
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &sum))
	assert.Equal(t, int64(1), sum.OpenTotal)
	assert.Equal(t, int64(0), sum.OpenBySeverity["critical"])
	assert.Equal(t, int64(1), sum.AcceptedTotal)
	assert.Equal(t, int64(1), sum.FalsePositiveTotal)
	assert.Equal(t, int64(1), sum.AcceptedExpiring30d)

	// Commenti e storia.
	w = call(router, http.MethodPost, fmt.Sprintf("/api/findings/%d/comments", ids["tcp/23"]), dto.CommentRequest{Text: "confermato con il SOC"}, nil)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	assert.Equal(t, http.StatusBadRequest, call(router, http.MethodPost, fmt.Sprintf("/api/findings/%d/comments", ids["tcp/23"]), dto.CommentRequest{Text: " "}, nil).Code)
	assert.Equal(t, http.StatusBadRequest, call(router, http.MethodPost, fmt.Sprintf("/api/findings/%d/comments", ids["tcp/23"]),
		dto.CommentRequest{Text: strings.Repeat("x", 4001)}, nil).Code)
	assert.Equal(t, http.StatusNotFound, call(router, http.MethodPost, "/api/findings/999999/comments", dto.CommentRequest{Text: "x"}, nil).Code)
	w = call(router, http.MethodGet, fmt.Sprintf("/api/findings/%d", ids["tcp/23"]), nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	d = decodeDetail(t, w.Body.Bytes())
	require.Len(t, d.Comments, 1)
	assert.Equal(t, "confermato con il SOC", d.Comments[0].Text)
	w = call(router, http.MethodGet, fmt.Sprintf("/api/findings/%d/history", ids["tcp/23"]), nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	var hist []dto.TriageEventDTO
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &hist))
	require.Len(t, hist, 1)
	assert.Equal(t, model.TriageNone, hist[0].FromState)
	assert.Equal(t, model.TriageFalsePositive, hist[0].ToState)
	assert.Equal(t, "honeypot", hist[0].Reason)
	assert.Equal(t, "team-rete", hist[0].ToAssignee)
	assert.Equal(t, http.StatusNotFound, call(router, http.MethodGet, "/api/findings/999999/history", nil, nil).Code)

	// Il run successivo risolve tcp/80 (preso in carico: torna none) e
	// tcp/23 (falso positivo: resta).
	scan.set(false, fnd("10.8.0.1", "tcp/21", plugincontract.SeverityHigh, "ftp"))
	w = call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	all := listFindings(t, router, wfq+"&status=all")
	byKey := map[string]dto.FindingDTO{}
	for _, it := range all.Items {
		byKey[it.Key] = it
	}
	assert.Equal(t, model.TriageFalsePositive, byKey["tcp/23"].TriageState)
	assert.Equal(t, model.TriageNone, byKey["tcp/80"].TriageState)
	// Presa in carico di un risolto: 409.
	assert.Equal(t, http.StatusConflict, patch("tcp/80", map[string]any{"state": "acknowledged"}).Code)

	// Modifica in blocco.
	w = call(router, http.MethodPost, "/api/findings/triage", dto.BulkTriageRequest{
		IDs: []uint{ids["tcp/23"], ids["tcp/21"], ids["tcp/80"], 999999}, TriageRequest: dto.TriageRequest{Assignee: ptrS("bob")},
	}, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var res dto.BulkTriageResult
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &res))
	assert.Equal(t, 3, res.Updated)
	require.Len(t, res.Errors, 1)
	assert.Equal(t, uint(999999), res.Errors[0].ID)
	assert.Equal(t, int64(3), listFindings(t, router, wfq+"&status=all&assignee=bob").Total)
	troppi := make([]uint, 501)
	for i := range troppi {
		troppi[i] = uint(i + 1)
	}
	w = call(router, http.MethodPost, "/api/findings/triage", dto.BulkTriageRequest{IDs: troppi, TriageRequest: dto.TriageRequest{Assignee: ptrS("x")}}, nil)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	w = call(router, http.MethodPost, "/api/findings/triage", map[string]any{"ids": []uint{ids["tcp/21"]}}, nil)
	assert.Equal(t, http.StatusBadRequest, w.Code, "nessuna modifica")

	// CSV e report: le colonne e la riga del triage.
	w = call(router, http.MethodGet, "/api/findings/export.csv?"+wfq+"&status=all&triage=false_positive", nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	rows, err := csv.NewReader(strings.NewReader(w.Body.String())).ReadAll()
	require.NoError(t, err)
	require.Len(t, rows, 2)
	n := len(rows[0])
	assert.Equal(t, []string{"triage_state", "triage_reason", "triage_expires_at", "assignee", "triage_updated_by", "triage_updated_at"}, rows[0][n-6:])
	assert.Equal(t, []string{"false_positive", "honeypot", "", "bob"}, rows[1][n-6:n-2])
	w = call(router, http.MethodGet, "/api/reports/findings.html?"+wfq+"&status=all&triage=false_positive", nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), "Triage: Falso positivo · motivo: honeypot · assegnato a bob")
	assert.Contains(t, w.Body.String(), "<dt>Triage</dt><dd>Falso positivo</dd>")
}
