package test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/accesso"
	"go-va-continous-scanner/services/assetmetasync"
	"go-va-continous-scanner/services/evidencepack"
	"go-va-continous-scanner/services/exposuregraph"
	"go-va-continous-scanner/services/findingsreport"
	"go-va-continous-scanner/services/slabreach"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// teamsScenarioCoda e la coda di TestTeams (approvazioni, metriche, nodi
// reads-all-data, vista admin); corpo invariato, stato per parametro.
func teamsScenarioCoda(t *testing.T, router *gin.Engine, db *gorm.DB, admin map[string]string, tina []*http.Cookie, get func(string) int, wfB, wfC dto.WorkflowResponse, run dto.RunResponse) {
	// Un'approvazione di un workflow comune si vede, ma la decide un
	// amministratore.
	apr := model.Approval{WorkflowID: wfC.ID, RunID: run.ID, OriginRunID: run.ID, Status: model.ApprovalPending, Title: "ok?", ExpiresAt: time.Now().UTC().Add(time.Hour)}
	require.NoError(t, db.Create(&apr).Error)
	assert.Equal(t, http.StatusOK, get(fmt.Sprintf("/api/approvals/%d", apr.ID)))
	w := browser(router, http.MethodPost, fmt.Sprintf("/api/approvals/%d/decision", apr.ID), `{"decision":"approved"}`, tina, sameOrigin)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	// Le metriche contano tutti i team, anche su /metrics.
	assert.Equal(t, http.StatusForbidden, get("/metrics"))

	// Un workflow comune con un nodo che legge i dati di tutti non si lancia,
	// e i suoi run e le sue approvazioni non si vedono più: l'output porta i
	// dati di tutti i team.
	require.NoError(t, db.Create(&model.Node{WorkflowID: wfC.ID, Name: "report", PluginID: findingsreport.ID}).Error)
	w = browser(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wfC.ID), "", tina, sameOrigin)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Equal(t, http.StatusNotFound, get(fmt.Sprintf("/api/runs/%d", run.ID)))
	assert.Equal(t, http.StatusNotFound, get(fmt.Sprintf("/api/runs/%d/summary", run.ID)))
	assert.Equal(t, http.StatusNotFound, get(fmt.Sprintf("/api/approvals/%d", apr.ID)))
	w = browser(router, http.MethodGet, "/api/approvals", "", tina, nil)
	require.Equal(t, http.StatusOK, w.Code)
	assert.NotContains(t, w.Body.String(), `"title":"ok?"`)
	assert.Equal(t, http.StatusOK, call(router, http.MethodGet, fmt.Sprintf("/api/runs/%d", run.ID), nil, admin).Code)
	// L'elenco di accesso coincide con i plugin che dichiarano
	// reads:all-data, come li elenca GET /api/plugins (nodi integrati
	// compresi), e contiene i nodi integrati che leggono i dati di tutti.
	w = call(router, http.MethodGet, "/api/plugins", nil, admin)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var elenco []pluginhost.Entry
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &elenco))
	var conDatiDiTutti []string
	for _, e := range elenco {
		if e.Manifest.HasEffect(plugincontract.EffectReadsAllData) {
			conDatiDiTutti = append(conDatiDiTutti, e.ID)
		}
	}
	assert.ElementsMatch(t, conDatiDiTutti, accesso.NodiDiTutti())
	assert.Subset(t, accesso.NodiDiTutti(), []string{findingsreport.ID, slabreach.ID, evidencepack.ID, exposuregraph.ID, assetmetasync.ID})

	// L'admin vede tutto, b compreso.
	w = call(router, http.MethodGet, fmt.Sprintf("/api/workflows/%d", wfB.ID), nil, admin)
	assert.Equal(t, http.StatusOK, w.Code)
}
