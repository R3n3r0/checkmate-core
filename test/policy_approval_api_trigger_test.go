package test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAutoApprovazioneTriggerEChiaviAPI: chi crea un trigger ne risponde
// (created_by, salvato nel trigger), e il lancio di un token API si
// riconosce dall'ID della chiave: un'altra chiave con lo stesso nome decide
// la richiesta, la stessa chiave no.
func TestAutoApprovazioneTriggerEChiaviAPI(t *testing.T) {
	router, db, idp := oidcEnv(t)
	senzaRegole(t, db)
	t.Cleanup(func() { db.Where("1 = 1").Delete(&model.APIKey{}) })
	idp.setUser("ada", "ada@example.com", "cm-admin")
	ada := []*http.Cookie{login(t, router)}

	b, _ := json.Marshal(map[string]any{"name": "rete-interna-2", "team": "*", "effects": []string{"net:private"}, "outcome": "approvazione"})
	w := browser(router, http.MethodPost, "/api/admin/policy/rules", string(b), ada, sameOrigin)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	team := "a"
	b, _ = json.Marshal(dto.WorkflowCreateRequest{Name: "policy-trigger", Team: &team, Nodes: []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so"}}})
	w = browser(router, http.MethodPost, "/api/workflows", string(b), ada, sameOrigin)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var wf dto.WorkflowResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))

	// Il trigger salva chi lo crea.
	w = browser(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/triggers", wf.ID), `{"cron_expr":"@daily"}`, ada, sameOrigin)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var tr dto.TriggerResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &tr))
	assert.Equal(t, "persona:sub=ada;email=ada@example.com", tr.CreatedBy)
	var riga model.Trigger
	require.NoError(t, db.First(&riga, tr.ID).Error)
	assert.Equal(t, tr.CreatedBy, riga.CreatedBy)

	// Due chiavi con lo stesso nome.
	admin := map[string]string{"Authorization": "Bearer sso-adm"}
	chiave := func() string {
		w := call(router, http.MethodPost, "/api/admin/api-keys", map[string]any{"name": "ci", "role": "operator"}, admin)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		var out struct {
			Token string `json:"token"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
		return out.Token
	}
	uno, due := chiave(), chiave()
	bearer := func(tok string) map[string]string { return map[string]string{"Authorization": "Bearer " + tok} }
	w = call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, bearer(uno))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var run dto.RunResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &run))
	require.Equal(t, model.RunWaiting, run.Status, run.Error)
	w = call(router, http.MethodGet, fmt.Sprintf("/api/approvals?run_id=%d", run.ID), nil, bearer(uno))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var page dto.ApprovalPage
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
	require.Len(t, page.Items, 1)
	q := page.Items[0]
	// Le chiavi le ha create ADMIN_TOKEN: un token statico è fra i
	// richiedenti, e nessun token statico decide.
	assert.Regexp(t, `^apikey:id=\d+;nome=ci,token$`, q.RequestedBy)
	assert.False(t, q.CanDecide)
	decidi := func(hdr map[string]string) *httptest.ResponseRecorder {
		return call(router, http.MethodPost, fmt.Sprintf("/api/approvals/%d/decision", q.ID), map[string]string{"decision": "approve"}, hdr)
	}
	w = decidi(bearer(uno))
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	w = decidi(admin)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	w = decidi(bearer(due))
	assert.Equal(t, http.StatusOK, w.Code, w.Body.String())

	// Una chiave creata da ada dalla console: ada non approva i run lanciati
	// con la chiave, né i run dei trigger creati con la chiave; bea sì.
	idp.setUser("bea", "bea@example.com", "cm-op")
	bea := []*http.Cookie{login(t, router)}
	w = browser(router, http.MethodPost, "/api/admin/api-keys", `{"name":"di-ada","role":"operator"}`, ada, sameOrigin)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var dAda struct {
		Token string `json:"token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &dAda))
	w = call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, bearer(dAda.Token))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &run))
	require.Equal(t, model.RunWaiting, run.Status, run.Error)
	idAda := run.NodeRuns[0].Policy.Approvazione.ID
	var riga2 model.Approval
	require.NoError(t, db.First(&riga2, idAda).Error)
	assert.Regexp(t, `^apikey:id=\d+;nome=di-ada,persona:sub=ada@example.com;email=ada@example.com$`, riga2.RequestedBy)
	w = browser(router, http.MethodPost, fmt.Sprintf("/api/approvals/%d/decision", idAda), `{"decision":"approve"}`, ada, sameOrigin)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	w = call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/triggers", wf.ID), map[string]string{"cron_expr": "@weekly"}, bearer(dAda.Token))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &tr))
	assert.Regexp(t, `^apikey:id=\d+;nome=di-ada,persona:sub=ada@example.com;email=ada@example.com$`, tr.CreatedBy)
	w = browser(router, http.MethodPost, fmt.Sprintf("/api/approvals/%d/decision", idAda), `{"decision":"approve"}`, bea, sameOrigin)
	assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
}
