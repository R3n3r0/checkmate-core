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

// TestApprovazioneDaPolicyAPI: una regola con esito "approvazione" scritta
// dall'API ferma il nodo prima che parta: il run è WAITING e la richiesta
// compare in /api/approvals con kind policy, regola e chi ha lanciato. Chi
// ha lanciato non la decide (403, can_decide falso), nemmeno un token
// statico per un lancio da token statico; un'altra persona sì, e il run
// prosegue da solo con il nodo partito.
func TestApprovazioneDaPolicyAPI(t *testing.T) {
	router, db, idp := oidcEnv(t)
	senzaRegole(t, db)
	idp.setUser("ada", "ada@example.com", "cm-admin")
	ada := []*http.Cookie{login(t, router)}
	idp.setUser("oscar", "oscar@example.com", "cm-op")
	oscar := []*http.Cookie{login(t, router)}

	b, _ := json.Marshal(map[string]any{"name": "rete-interna", "description": "serve il change", "team": "*",
		"effects": []string{"net:private"}, "outcome": "approvazione"})
	w := browser(router, http.MethodPost, "/api/admin/policy/rules", string(b), ada, sameOrigin)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var regola regolaVista
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &regola))
	assert.Equal(t, "approvazione", regola.Outcome)

	team := "a"
	b, _ = json.Marshal(dto.WorkflowCreateRequest{Name: "policy-approvazione", Team: &team, Nodes: []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so"}}})
	w = browser(router, http.MethodPost, "/api/workflows", string(b), ada, sameOrigin)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var wf dto.WorkflowResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))

	// La previsione dice approvazione.
	w = browser(router, http.MethodGet, fmt.Sprintf("/api/workflows/%d/policy", wf.ID), "", ada, nil)
	require.Equal(t, http.StatusOK, w.Code)
	var prev dto.WorkflowPolicyPreview
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &prev))
	require.Len(t, prev.Items, 1)
	assert.Equal(t, "approvazione", prev.Items[0].Esito)

	leggi := func(id uint) dto.RunResponse {
		t.Helper()
		w := browser(router, http.MethodGet, fmt.Sprintf("/api/runs/%d", id), "", ada, nil)
		require.Equal(t, http.StatusOK, w.Code)
		var r dto.RunResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &r))
		return r
	}
	richiesta := func(runID uint, cookie []*http.Cookie, hdr map[string]string) dto.ApprovalDTO {
		t.Helper()
		var w2 = browser(router, http.MethodGet, fmt.Sprintf("/api/approvals?run_id=%d", runID), "", cookie, hdr)
		require.Equal(t, http.StatusOK, w2.Code, w2.Body.String())
		var page dto.ApprovalPage
		require.NoError(t, json.Unmarshal(w2.Body.Bytes(), &page))
		require.Len(t, page.Items, 1)
		return page.Items[0]
	}
	aspetta := func(id uint, stato model.RunStatus) dto.RunResponse {
		t.Helper()
		limite := time.Now().Add(10 * time.Second)
		for {
			r := leggi(id)
			if r.Status == stato {
				return r
			}
			if time.Now().After(limite) {
				t.Fatalf("run %d è %s (%s), atteso %s", id, r.Status, r.Error, stato)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	// Lanciato da oscar dalla console.
	w = browser(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), "", oscar, sameOrigin)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var run dto.RunResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &run))
	require.Equal(t, model.RunWaiting, run.Status, run.Error)
	require.Len(t, run.NodeRuns, 1)
	nr := run.NodeRuns[0]
	assert.Equal(t, model.RunWaiting, nr.Status)
	require.NotNil(t, nr.Policy)
	require.NotNil(t, nr.Policy.Approvazione)
	assert.Equal(t, "approvazione", nr.Policy.Esito)
	assert.Equal(t, regola.ID, nr.Policy.Regola)
	assert.Equal(t, "pending", nr.Policy.Approvazione.Stato)

	q := richiesta(run.ID, oscar, nil)
	assert.Equal(t, nr.Policy.Approvazione.ID, q.ID)
	assert.Equal(t, "policy", q.Kind)
	assert.Equal(t, regola.ID, q.Rule)
	assert.Equal(t, "persona:sub=oscar;email=oscar@example.com", q.RequestedBy)
	assert.False(t, q.SignedLinks)
	assert.False(t, q.CanDecide)
	assert.Contains(t, q.Reason, "chi ha lanciato il run")
	assert.Contains(t, q.Message, `la regola "rete-interna" chiede un'approvazione`)

	decidiCon := func(cookie []*http.Cookie, hdr map[string]string, decisione string) int {
		body, _ := json.Marshal(map[string]string{"decision": decisione})
		h := map[string]string{}
		for k, v := range sameOrigin {
			h[k] = v
		}
		for k, v := range hdr {
			h[k] = v
		}
		return browser(router, http.MethodPost, fmt.Sprintf("/api/approvals/%d/decision", q.ID), string(body), cookie, h).Code
	}
	assert.Equal(t, http.StatusForbidden, decidiCon(oscar, nil, "approve"))
	assert.Equal(t, http.StatusForbidden, decidiCon(oscar, nil, "reject"))
	// Né se rientra e l'IdP non manda l'email (stesso subject), né con lo
	// stesso indirizzo da un altro account dell'IdP.
	idp.setUser("oscar", "", "cm-op")
	oscarSenzaEmail := []*http.Cookie{login(t, router)}
	assert.Equal(t, http.StatusForbidden, decidiCon(oscarSenzaEmail, nil, "approve"))
	idp.setUser("oscar-2", "Oscar@Example.com", "cm-op")
	oscarAltroSub := []*http.Cookie{login(t, router)}
	assert.Equal(t, http.StatusForbidden, decidiCon(oscarAltroSub, nil, "approve"))
	assert.True(t, richiesta(run.ID, ada, nil).CanDecide)
	assert.Equal(t, http.StatusOK, decidiCon(ada, nil, "approve"))
	run = aspetta(run.ID, model.RunSuccess)
	require.NotNil(t, run.NodeRuns[0].Policy.Approvazione)
	assert.Equal(t, "approved", run.NodeRuns[0].Policy.Approvazione.Stato)
	assert.Equal(t, "ada@example.com", run.NodeRuns[0].Policy.Approvazione.DecisaDa)

	// Lanciato con API_TOKEN: nessun token statico lo decide, una persona sì.
	operatoreTok := map[string]string{"Authorization": "Bearer sso-op"}
	adminTok := map[string]string{"Authorization": "Bearer sso-adm"}
	w = call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, operatoreTok)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &run))
	require.Equal(t, model.RunWaiting, run.Status)
	q = richiesta(run.ID, nil, adminTok)
	assert.Equal(t, "token", q.RequestedBy)
	assert.False(t, q.CanDecide)
	w = call(router, http.MethodPost, fmt.Sprintf("/api/approvals/%d/decision", q.ID), map[string]string{"decision": "approve"}, adminTok)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "token statico")
	assert.Equal(t, http.StatusOK, decidiCon(ada, nil, "reject"))
	run = aspetta(run.ID, model.RunFailed)
	assert.Contains(t, run.NodeRuns[0].Error, "rifiutata da ada@example.com")
}
