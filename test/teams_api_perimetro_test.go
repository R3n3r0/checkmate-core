package test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// teamsScenario e la parte centrale di TestTeams (perimetro di visibilita e
// gestione per team); lo stato del setup arriva per parametro, corpo invariato.
func teamsScenario(t *testing.T, router *gin.Engine, db *gorm.DB, admin map[string]string, tina []*http.Cookie, get func(string) int, wfA, wfB, wfC dto.WorkflowResponse, fA, fB, fC model.Finding, asB model.AssetMeta) dto.RunResponse {
	// /api/me dice i team.
	w := browser(router, http.MethodGet, "/api/me", "", tina, nil)
	require.Equal(t, http.StatusOK, w.Code)
	var me struct {
		PerTeam bool     `json:"per_team"`
		Teams   []string `json:"teams"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &me))
	assert.True(t, me.PerTeam)
	assert.Equal(t, []string{"a"}, me.Teams)

	// Lista dei workflow: a e comune, non b.
	w = browser(router, http.MethodGet, "/api/workflows", "", tina, nil)
	require.Equal(t, http.StatusOK, w.Code)
	var lista []dto.WorkflowSummary
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &lista))
	visti := map[uint]bool{}
	for _, s := range lista {
		visti[s.ID] = true
	}
	assert.True(t, visti[wfA.ID] && visti[wfC.ID])
	assert.False(t, visti[wfB.ID], "il workflow di b non va in lista")

	// Per ID: b non esiste, in nessuna delle sue route.
	for _, p := range []string{"/api/workflows/%d", "/api/workflows/%d/runs", "/api/workflows/%d/triggers",
		"/api/workflows/%d/export", "/api/workflows/%d/revisions", "/api/workflows/%d/state"} {
		assert.Equal(t, http.StatusNotFound, get(fmt.Sprintf(p, wfB.ID)), p)
	}
	assert.Equal(t, http.StatusOK, get(fmt.Sprintf("/api/workflows/%d", wfA.ID)))
	assert.Equal(t, http.StatusNotFound, get(fmt.Sprintf("/api/findings/%d", fB.ID)))
	assert.Equal(t, http.StatusNotFound, get(fmt.Sprintf("/api/assets/%d", asB.ID)))
	w = browser(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wfB.ID), "", tina, sameOrigin)
	assert.Equal(t, http.StatusNotFound, w.Code)

	// Il comune si lancia ma non si modifica né si cancella.
	w = browser(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wfC.ID), "", tina, sameOrigin)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var run dto.RunResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &run))
	assert.Equal(t, http.StatusOK, get(fmt.Sprintf("/api/runs/%d", run.ID)))
	w = browser(router, http.MethodDelete, fmt.Sprintf("/api/workflows/%d", wfC.ID), "", tina, sameOrigin)
	assert.Equal(t, http.StatusForbidden, w.Code)
	w = browser(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/triggers", wfC.ID), `{"cron_expr":"@daily"}`, tina, sameOrigin)
	assert.Equal(t, http.StatusForbidden, w.Code)

	// Un run di b non si legge né si confronta.
	var runB model.WorkflowRun
	runB = model.WorkflowRun{WorkflowID: wfB.ID, Status: model.RunSuccess}
	require.NoError(t, db.Create(&runB).Error)
	assert.Equal(t, http.StatusNotFound, get(fmt.Sprintf("/api/runs/%d", runB.ID)))
	assert.Equal(t, http.StatusNotFound, get(fmt.Sprintf("/api/runs/%d/summary", runB.ID)))
	assert.Equal(t, http.StatusNotFound, get(fmt.Sprintf("/api/runs/compare?base=%d&target=%d", run.ID, runB.ID)))
	// run_id di un run di un altro team, anche potato: lo stesso errore di
	// un run che non c'è.
	require.NoError(t, db.Model(&runB).Update("output_pruned", true).Error)
	wb := browser(router, http.MethodGet, fmt.Sprintf("/api/findings?run_id=%d", runB.ID), "", tina, nil)
	assert.Equal(t, http.StatusBadRequest, wb.Code)
	assert.Contains(t, wb.Body.String(), fmt.Sprintf("il run %d non esiste", runB.ID))

	// Finding: solo quelli di a e dei comuni, anche chiedendo b per nome.
	w = browser(router, http.MethodGet, "/api/findings?search=SSH&size=500", "", tina, nil)
	require.Equal(t, http.StatusOK, w.Code)
	var page dto.FindingPage
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
	for _, f := range page.Items {
		assert.NotEqual(t, wfB.ID, f.WorkflowID, "un finding di b nella lista")
	}
	w = browser(router, http.MethodGet, fmt.Sprintf("/api/findings?workflow_id=%d", wfB.ID), "", tina, nil)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
	assert.Zero(t, page.Total)
	w = browser(router, http.MethodPost, "/api/findings/triage",
		fmt.Sprintf(`{"ids":[%d],"state":"acknowledged"}`, fB.ID), tina, sameOrigin)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "finding non trovato")

	// Finding comune: tina lo legge (dettaglio e storia), ma non ne modifica
	// triage o commenti (lo gestisce solo un amministratore), e la modifica
	// in blocco lo salta, come per i finding di un altro team.
	ack := `{"state":"acknowledged"}`
	assert.Equal(t, http.StatusOK, get(fmt.Sprintf("/api/findings/%d", fC.ID)))
	assert.Equal(t, http.StatusOK, get(fmt.Sprintf("/api/findings/%d/history", fC.ID)))
	assert.Equal(t, http.StatusForbidden, browser(router, http.MethodPatch, fmt.Sprintf("/api/findings/%d/triage", fC.ID), ack, tina, sameOrigin).Code)
	assert.Equal(t, http.StatusForbidden, browser(router, http.MethodPost, fmt.Sprintf("/api/findings/%d/comments", fC.ID), `{"text":"x"}`, tina, sameOrigin).Code)
	w = browser(router, http.MethodPost, "/api/findings/triage",
		fmt.Sprintf(`{"ids":[%d],"state":"acknowledged"}`, fC.ID), tina, sameOrigin)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "finding non trovato")
	// Un finding di un altro team, chiamato per ID in scrittura: non esiste.
	assert.Equal(t, http.StatusNotFound, browser(router, http.MethodPatch, fmt.Sprintf("/api/findings/%d/triage", fB.ID), ack, tina, sameOrigin).Code)

	// Un finding del suo team: tina lo gestisce (triage, commenti, blocco).
	w = browser(router, http.MethodPatch, fmt.Sprintf("/api/findings/%d/triage", fA.ID), ack, tina, sameOrigin)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, http.StatusCreated, browser(router, http.MethodPost, fmt.Sprintf("/api/findings/%d/comments", fA.ID), `{"text":"ci lavoro io"}`, tina, sameOrigin).Code)
	w = browser(router, http.MethodPost, "/api/findings/triage",
		fmt.Sprintf(`{"ids":[%d],"state":"false_positive","reason":"interno"}`, fA.ID), tina, sameOrigin)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), `"updated":1`)
	// E l'admin gestisce il finding comune (false_positive vale anche se il
	// finding è stato risolto da un run del workflow comune).
	assert.Equal(t, http.StatusOK, call(router, http.MethodPatch, fmt.Sprintf("/api/findings/%d/triage", fC.ID), map[string]any{"state": "false_positive", "reason": "interno"}, admin).Code)

	// Asset: crearne uno lo mette nel team; uno comune non si crea.
	w = browser(router, http.MethodPost, "/api/assets", `{"host":"teams-a.example"}`, tina, sameOrigin)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var as dto.AssetDTO
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &as))
	assert.Equal(t, "a", as.Team)
	w = browser(router, http.MethodPost, "/api/assets", `{"host":"teams-c.example","team":""}`, tina, sameOrigin)
	assert.Equal(t, http.StatusForbidden, w.Code)
	w = browser(router, http.MethodPost, "/api/assets", `{"host":"teams-d.example","team":"b"}`, tina, sameOrigin)
	assert.Equal(t, http.StatusForbidden, w.Code)
	w = browser(router, http.MethodGet, "/api/assets?search=teams-&size=500", "", tina, nil)
	assert.NotContains(t, w.Body.String(), "teams-b.example")

	// Un workflow nuovo va nel suo unico team; spostarlo in b no.
	w = browser(router, http.MethodPost, "/api/workflows",
		`{"name":"mio","nodes":[{"key":"s","name":"scan","plugin_id":"fd-scan@so"}],"edges":[]}`, tina, sameOrigin)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var mio dto.WorkflowResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &mio))
	assert.Equal(t, "a", mio.Team)
	w = browser(router, http.MethodPut, fmt.Sprintf("/api/workflows/%d", mio.ID),
		`{"name":"mio","team":"b","nodes":[{"key":"s","name":"scan","plugin_id":"fd-scan@so"}],"edges":[]}`, tina, sameOrigin)
	assert.Equal(t, http.StatusForbidden, w.Code)

	// Fuori dai team: plugin fuori da un workflow, audit, inventario vecchio.
	assert.Equal(t, http.StatusForbidden, get("/api/audit"))
	assert.Equal(t, http.StatusForbidden, get("/api/hosts"))
	w = browser(router, http.MethodPost, "/api/plugins/execute", `{}`, tina, sameOrigin)
	assert.Equal(t, http.StatusForbidden, w.Code)

	// Un ID scritto come "+N" non scavalca il perimetro (strconv.Atoi lo
	// accetterebbe).
	assert.Equal(t, http.StatusNotFound, get(fmt.Sprintf("/api/workflows/+%d", wfB.ID)))
	assert.Equal(t, http.StatusNotFound, get(fmt.Sprintf("/api/runs/+%d", runB.ID)))
	assert.Equal(t, http.StatusNotFound, get(fmt.Sprintf("/api/runs/compare?base=+%d&target=%d", runB.ID, run.ID)))
	w = browser(router, http.MethodDelete, fmt.Sprintf("/api/workflows/+%d", wfC.ID), "", tina, sameOrigin)
	assert.Equal(t, http.StatusNotFound, w.Code)

	// I metadati di un asset di b non compaiono sui finding di a.
	require.NoError(t, db.Create(&model.AssetMeta{Host: "10.77.0.1", Team: "b", Owner: "segreto-b", Status: model.AssetConfirmed}).Error)
	t.Cleanup(func() { db.Where("host = ?", "10.77.0.1").Delete(&model.AssetMeta{}) })
	for _, p := range []string{fmt.Sprintf("/api/findings?workflow_id=%d", wfA.ID), "/api/findings/hosts", "/api/dashboard/summary", "/api/findings?owner=segreto-b"} {
		w = browser(router, http.MethodGet, p, "", tina, nil)
		require.Equal(t, http.StatusOK, w.Code, p)
		assert.NotContains(t, w.Body.String(), "segreto-b", p)
	}
	w = browser(router, http.MethodGet, "/api/findings?owner=segreto-b", "", tina, nil)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
	assert.Zero(t, page.Total, "il filtro owner non deve dire niente degli asset di b")

	return run
}
