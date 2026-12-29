package test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	// I fusi come nel binario del server (main.go).
	_ "time/tzdata"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/flow"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRegolePolicyNeiRun: una regola del DB ferma i nodi a cui si applica,
// la decisione nel run ha il suo ID, e la previsione dice lo stesso.
func TestRegolePolicyNeiRun(t *testing.T) {
	router, db, idp := oidcEnv(t)
	senzaRegole(t, db)
	idp.setUser("ada", "ada@example.com", "cm-admin")
	ada := []*http.Cookie{login(t, router)}

	crea := func(nome, team string) uint {
		t.Helper()
		b, _ := json.Marshal(dto.WorkflowCreateRequest{Name: nome, Team: &team, Nodes: []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so"}}})
		w := browser(router, http.MethodPost, "/api/workflows", string(b), ada, sameOrigin)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		var wf dto.WorkflowResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))
		return wf.ID
	}
	// Il lancio dalla console: persona, origine manuale.
	lancia := func(wf uint) dto.NodeRunResponse {
		t.Helper()
		w := browser(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf), "", ada, sameOrigin)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var r dto.RunResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &r))
		w = browser(router, http.MethodGet, fmt.Sprintf("/api/runs/%d", r.ID), "", ada, nil)
		require.Equal(t, http.StatusOK, w.Code)
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &r))
		require.Len(t, r.NodeRuns, 1)
		require.NotNil(t, r.NodeRuns[0].Policy, w.Body.String())
		return r.NodeRuns[0]
	}
	prevede := func(wf uint, origine string) dto.NodePolicyPreview {
		t.Helper()
		percorso := fmt.Sprintf("/api/workflows/%d/policy", wf)
		if origine != "" {
			percorso += "?origine=" + origine
		}
		w := browser(router, http.MethodGet, percorso, "", ada, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var out dto.WorkflowPolicyPreview
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
		require.Len(t, out.Items, 1)
		assert.Equal(t, "fd-scan@so", out.Items[0].PluginID)
		return out.Items[0]
	}
	regola := func(body map[string]any) regolaVista {
		t.Helper()
		b, _ := json.Marshal(body)
		w := browser(router, http.MethodPost, "/api/admin/policy/rules", string(b), ada, sameOrigin)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		var v regolaVista
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &v))
		return v
	}
	stessa := func(nr dto.NodeRunResponse, p dto.NodePolicyPreview) {
		t.Helper()
		assert.Equal(t, nr.Policy.Esito, p.Esito)
		assert.Equal(t, nr.Policy.Regola, p.Regola)
		assert.Equal(t, flow.PrefissoPrevisione+nr.Policy.Motivo, p.Motivo)
	}
	wfA, wfC := crea("policy-db-a", "a"), crea("policy-db-comune", "")

	// Senza regole: compatibilità.
	assert.Equal(t, "compatibilita", prevede(wfA, "").Regola)

	// fd-scan non dichiara effetti: vale il default prudente, intrusive
	// compreso.
	r := regola(map[string]any{"name": "niente invasivi", "description": "solo con il change approvato", "team": "*", "effects": []string{"intrusive"}})
	nr := lancia(wfA)
	assert.Equal(t, model.RunFailed, nr.Status)
	assert.Equal(t, "nega", nr.Policy.Esito)
	assert.Equal(t, r.ID, nr.Policy.Regola)
	assert.Equal(t, `la regola "niente invasivi" nega l'effetto intrusive: solo con il change approvato`, nr.Policy.Motivo)
	assert.Equal(t, nr.Error, nr.Policy.Motivo)
	var salvato model.NodeRun
	require.NoError(t, db.Where("node_id = ?", nr.NodeID).Order("id DESC").First(&salvato).Error)
	assert.Contains(t, salvato.Policy, `"regola":"`+r.ID+`"`)
	p := prevede(wfA, "")
	stessa(nr, p)
	assert.True(t, strings.HasPrefix(p.Motivo, "previsione"))
	// Il workflow comune resta fuori.
	nrC := lancia(wfC)
	assert.Equal(t, model.RunSuccess, nrC.Status)
	stessa(nrC, prevede(wfC, ""))

	// Con include_shared anche il comune.
	b, _ := json.Marshal(map[string]any{"name": "niente invasivi", "team": "*", "effects": []string{"intrusive"}, "include_shared": true})
	w := browser(router, http.MethodPut, "/api/admin/policy/rules/"+r.ID, string(b), ada, sameOrigin)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	nrC = lancia(wfC)
	assert.Equal(t, model.RunFailed, nrC.Status)
	assert.Equal(t, r.ID, nrC.Policy.Regola)
	stessa(nrC, prevede(wfC, ""))

	// Disabilitata non conta.
	b, _ = json.Marshal(map[string]any{"name": "niente invasivi", "team": "*", "effects": []string{"intrusive"}, "include_shared": true, "enabled": false})
	w = browser(router, http.MethodPut, "/api/admin/policy/rules/"+r.ID, string(b), ada, sameOrigin)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	nr = lancia(wfA)
	assert.Equal(t, model.RunSuccess, nr.Status)
	assert.Equal(t, "compatibilita", nr.Policy.Regola)
	stessa(nr, prevede(wfA, ""))

	// Una regola sull'origine agente non tocca un lancio manuale; la
	// previsione con origine=agente la vede.
	ra := regola(map[string]any{"name": "niente invasivi dall'AI", "team": "*", "effects": []string{"intrusive"}, "origins": []string{"agente"}})
	nr = lancia(wfA)
	assert.Equal(t, model.RunSuccess, nr.Status)
	assert.Equal(t, "compatibilita", nr.Policy.Regola)
	stessa(nr, prevede(wfA, "manuale"))
	pa := prevede(wfA, "agente")
	assert.Equal(t, "nega", pa.Esito)
	assert.Equal(t, ra.ID, pa.Regola)

	// Origine sconosciuta: 400. Un workflow che non c'è: 404.
	assert.Equal(t, http.StatusBadRequest, browser(router, http.MethodGet, fmt.Sprintf("/api/workflows/%d/policy?origine=telepatia", wfA), "", ada, nil).Code)
	assert.Equal(t, http.StatusNotFound, browser(router, http.MethodGet, "/api/workflows/999999/policy", "", ada, nil).Code)
}

// TestPrevisionePolicyPerimetro: la previsione ha il perimetro della
// lettura del workflow: chi lavora per un altro team riceve 404.
func TestPrevisionePolicyPerimetro(t *testing.T) {
	t.Setenv("OIDC_TEAM_GROUP_PREFIX", "team-")
	router, db, idp := oidcEnv(t)
	senzaRegole(t, db)
	admin := map[string]string{"Authorization": "Bearer sso-adm"}
	crea := func(nome, team string) uint {
		t.Helper()
		w := call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{Name: nome, Team: &team, Nodes: nodiKey}, admin)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		var wf dto.WorkflowResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))
		return wf.ID
	}
	wfA, wfB := crea("prev-a", "a"), crea("prev-b", "b")
	idp.setUser("tina", "tina@example.com", "cm-view", "team-a")
	tina := []*http.Cookie{login(t, router)}
	assert.Equal(t, http.StatusOK, browser(router, http.MethodGet, fmt.Sprintf("/api/workflows/%d/policy", wfA), "", tina, nil).Code)
	assert.Equal(t, http.StatusNotFound, browser(router, http.MethodGet, fmt.Sprintf("/api/workflows/%d/policy", wfB), "", tina, nil).Code)
	assert.Equal(t, http.StatusOK, call(router, http.MethodGet, fmt.Sprintf("/api/workflows/%d/policy", wfB), nil, admin).Code)
}
