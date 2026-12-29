package test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSegretiDelTeam: con PLUGIN_SECRET_TEAMS un workflow di un team non usa
// i segreti legati a un altro team; lo stesso nodo nel team giusto, o in un
// workflow comune, parte.
func TestSegretiDelTeam(t *testing.T) {
	t.Setenv("PLUGIN_SECRET_TEAMS", "NETBOX_A@a")
	router, _, _ := setupFindingsRouter(t, &scanFinti{})
	lancia := func(team string) dto.RunResponse {
		t.Helper()
		w := call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{
			Name: "segreti-" + team, Team: &team,
			Nodes: []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so", Config: json.RawMessage(`{"sources":[{"token_env":"NETBOX_A"}]}`)}},
		}, nil)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		var wf dto.WorkflowResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))
		w = call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var r dto.RunResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &r))
		return r
	}
	b := lancia("b")
	assert.Equal(t, model.RunFailed, b.Status)
	assert.Contains(t, b.Error, `non e' concessa al team "b"`)
	assert.Equal(t, model.RunSuccess, lancia("a").Status)
	assert.Equal(t, model.RunSuccess, lancia("").Status)
}

// TestDecisioneDellaPolicyNelRun: il NodeRun registra la decisione della
// policy, anche quando nega il nodo; il motivo è l'errore del nodo.
func TestDecisioneDellaPolicyNelRun(t *testing.T) {
	t.Setenv("PLUGIN_SECRET_TEAMS", "NETBOX_A@a")
	router, _, _ := setupFindingsRouter(t, &scanFinti{})
	lancia := func(team string) dto.NodeRunResponse {
		t.Helper()
		w := call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{
			Name: "policy-" + team, Team: &team,
			Nodes: []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so", Config: json.RawMessage(`{"sources":[{"token_env":"NETBOX_A"}]}`)}},
		}, nil)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		var wf dto.WorkflowResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))
		w = call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var r dto.RunResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &r))
		// Lo stesso run riletto da GET /api/runs/:id.
		w = call(router, http.MethodGet, fmt.Sprintf("/api/runs/%d", r.ID), nil, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &r))
		require.Len(t, r.NodeRuns, 1)
		require.NotNil(t, r.NodeRuns[0].Policy, w.Body.String())
		return r.NodeRuns[0]
	}
	b := lancia("b")
	assert.Equal(t, model.RunFailed, b.Status)
	assert.Equal(t, "nega", b.Policy.Esito)
	assert.Equal(t, "env:PLUGIN_SECRET_TEAMS:NETBOX_A", b.Policy.Regola)
	assert.Equal(t, b.Error, b.Policy.Motivo)
	assert.NotContains(t, b.Policy.Motivo, "token_env")
	for _, team := range []string{"a", ""} {
		nr := lancia(team)
		assert.Equal(t, model.RunSuccess, nr.Status, team)
		assert.Equal(t, "consenti", nr.Policy.Esito, team)
		assert.Equal(t, "compatibilita", nr.Policy.Regola, team)
	}
}
