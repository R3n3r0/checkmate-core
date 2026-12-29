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

	"github.com/stretchr/testify/require"
)

// TestTeams percorre il perimetro dei team: un operatore del team "a" vede e
// gestisce i workflow, i run, i finding e gli asset del suo team, vede e
// lancia quelli comuni senza modificarli, e quelli del team "b" per lui non
// esistono, nemmeno con l'ID.
func TestTeams(t *testing.T) {
	t.Setenv("OIDC_TEAM_GROUP_PREFIX", "team-")
	router, db, idp := oidcEnv(t)
	admin := map[string]string{"Authorization": "Bearer sso-adm"}

	scan := 0
	crea := func(nome, team string) dto.WorkflowResponse {
		t.Helper()
		w := call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{
			Name: nome, Team: &team,
			Nodes: []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so"}},
		}, admin)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		var wf dto.WorkflowResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))
		t.Cleanup(func() { db.Exec("DELETE FROM findings WHERE workflow_id = ?", wf.ID) })
		return wf
	}
	wfA, wfB, wfC := crea("team-a", "a"), crea("team-b", "b"), crea("comune", "")
	require.Equal(t, "a", wfA.Team)

	// Un finding per workflow, su host diversi.
	for _, wf := range []dto.WorkflowResponse{wfA, wfB, wfC} {
		scan++
		host := fmt.Sprintf("10.77.0.%d", scan)
		db.Create(&model.Finding{Fingerprint: fmt.Sprintf("teams-%d", wf.ID), WorkflowID: wf.ID, Asset: host, Host: host,
			Kind: "open-port", Key: "tcp/22", Severity: string(plugincontract.SeverityHigh), SeverityRank: plugincontract.SeverityHigh.Rank(),
			Title: "SSH", Status: model.FindingOpen, FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC()})
	}
	var fB, fC, fA model.Finding
	require.NoError(t, db.Where("workflow_id = ?", wfB.ID).First(&fB).Error)
	require.NoError(t, db.Where("workflow_id = ?", wfC.ID).First(&fC).Error)
	require.NoError(t, db.Where("workflow_id = ?", wfA.ID).First(&fA).Error)
	var asB model.AssetMeta
	asB = model.AssetMeta{Host: "teams-b.example", Team: "b", Status: model.AssetConfirmed}
	require.NoError(t, db.Create(&asB).Error)
	t.Cleanup(func() { db.Where("host LIKE ?", "teams-%").Delete(&model.AssetMeta{}) })

	idp.setUser("tina", "tina@example.com", "cm-op", "team-a", "altro")
	tina := []*http.Cookie{login(t, router)}
	get := func(path string) int {
		return browser(router, http.MethodGet, path, "", tina, nil).Code
	}

	run := teamsScenario(t, router, db, admin, tina, get, wfA, wfB, wfC, fA, fB, fC, asB)
	teamsScenarioCoda(t, router, db, admin, tina, get, wfB, wfC, run)
}
