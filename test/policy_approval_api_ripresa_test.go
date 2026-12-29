package test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRipresaNonCambiaIRichiedentiAPI: ada lancia dalla console, bea
// rifiuta e il run fallisce; un token API (creato da ADMIN_TOKEN) lo
// riprende. La richiesta della ripresa ha fra i richiedenti anche ada, che
// non la approva; bea sì.
func TestRipresaNonCambiaIRichiedentiAPI(t *testing.T) {
	router, db, idp := oidcEnv(t)
	senzaRegole(t, db)
	t.Cleanup(func() { db.Where("1 = 1").Delete(&model.APIKey{}) })
	admin := map[string]string{"Authorization": "Bearer sso-adm"}
	idp.setUser("ada", "ada@example.com", "cm-op")
	ada := []*http.Cookie{login(t, router)}
	idp.setUser("bea", "bea@example.com", "cm-op")
	bea := []*http.Cookie{login(t, router)}

	w := call(router, http.MethodPost, "/api/admin/policy/rules", map[string]any{"name": "ripresa", "team": "*",
		"effects": []string{"net:private"}, "outcome": "approvazione", "include_shared": true}, admin)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	w = call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{Name: "ripresa",
		Nodes: []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so"}}}, admin)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var wf dto.WorkflowResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))

	w = browser(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), "", ada, sameOrigin)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var run dto.RunResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &run))
	require.Equal(t, model.RunWaiting, run.Status, run.Error)
	id := run.NodeRuns[0].Policy.Approvazione.ID
	w = browser(router, http.MethodPost, fmt.Sprintf("/api/approvals/%d/decision", id), `{"decision":"reject"}`, bea, sameOrigin)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Eventually(t, func() bool {
		var r model.WorkflowRun
		return db.First(&r, run.ID).Error == nil && r.Status == model.RunFailed
	}, 5*time.Second, 20*time.Millisecond)

	w = call(router, http.MethodPost, "/api/admin/api-keys", map[string]any{"name": "riprende", "role": "operator"}, admin)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var k struct {
		Token string `json:"token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &k))
	w = call(router, http.MethodPost, fmt.Sprintf("/api/runs/%d/resume", run.ID), nil, map[string]string{"Authorization": "Bearer " + k.Token})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var run2 dto.RunResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &run2))
	require.Equal(t, model.RunWaiting, run2.Status, run2.Error)
	require.NotNil(t, run2.NodeRuns[0].Policy)
	require.NotNil(t, run2.NodeRuns[0].Policy.Approvazione)
	id2 := run2.NodeRuns[0].Policy.Approvazione.ID
	require.NotEqual(t, id, id2)
	var q model.Approval
	require.NoError(t, db.First(&q, id2).Error)
	assert.Regexp(t, `^apikey:id=\d+;nome=riprende,token,persona:sub=ada;email=ada@example.com$`, q.RequestedBy)
	w = browser(router, http.MethodPost, fmt.Sprintf("/api/approvals/%d/decision", id2), `{"decision":"approve"}`, ada, sameOrigin)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	w = browser(router, http.MethodPost, fmt.Sprintf("/api/approvals/%d/decision", id2), `{"decision":"approve"}`, bea, sameOrigin)
	assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
}
