package test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
)

var nodiKey = []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so"}}

// TestAPIKeys: i token API creati dalla console hanno il loro ruolo, la loro
// scadenza e, se per team, lo stesso perimetro di una persona del team. Li
// crea e li revoca solo un amministratore; il token si vede una volta.
func TestAPIKeys(t *testing.T) {
	t.Setenv("OIDC_TEAM_GROUP_PREFIX", "team-")
	router, db, _ := oidcEnv(t)
	admin := map[string]string{"Authorization": "Bearer sso-adm"}
	op := map[string]string{"Authorization": "Bearer sso-op"}
	t.Cleanup(func() { db.Where("1 = 1").Delete(&model.APIKey{}) })

	crea := func(hdr map[string]string, body map[string]any) (int, string, uint) {
		t.Helper()
		w := call(router, http.MethodPost, "/api/admin/api-keys", body, hdr)
		var out struct {
			Token string `json:"token"`
			Key   struct {
				ID uint `json:"id"`
			} `json:"key"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out.Token, out.Key.ID
	}
	bearer := func(tok string) map[string]string { return map[string]string{"Authorization": "Bearer " + tok} }

	// Solo l'amministratore.
	code, _, _ := crea(op, map[string]any{"name": "ci", "role": "operator"})
	assert.Equal(t, http.StatusUnauthorized, code)
	for name, body := range map[string]map[string]any{
		"ruolo admin":         {"name": "x", "role": "admin"},
		"senza nome":          {"role": "operator"},
		"team senza per_team": {"name": "x", "role": "operator", "teams": []string{"a"}},
		"team non valido":     {"name": "x", "role": "operator", "per_team": true, "teams": []string{"A B"}},
		"scadenza troppo":     {"name": "x", "role": "operator", "expires_days": 1000},
	} {
		code, _, _ := crea(admin, body)
		assert.Equal(t, http.StatusBadRequest, code, name)
	}

	code, tokA, idA := crea(admin, map[string]any{"name": "ci team a", "role": "operator", "per_team": true, "teams": []string{"A"}})
	require.Equal(t, http.StatusCreated, code)
	assert.True(t, strings.HasPrefix(tokA, "cmk_"))
	_, tokView, _ := crea(admin, map[string]any{"name": "dashboard", "role": "viewer"})
	_, tokAll, idAll := crea(admin, map[string]any{"name": "sync", "role": "operator", "expires_days": 7})

	// La lista non contiene il token, né il suo hash.
	w := call(router, http.MethodGet, "/api/admin/api-keys", nil, admin)
	require.Equal(t, http.StatusOK, w.Code)
	assert.NotContains(t, w.Body.String(), tokA)
	assert.NotContains(t, w.Body.String(), "token_hash")
	assert.Contains(t, w.Body.String(), tokA[:10])

	// /api/me descrive il token.
	w = call(router, http.MethodGet, "/api/me", nil, bearer(tokA))
	require.Equal(t, http.StatusOK, w.Code)
	var me struct {
		User    string   `json:"user"`
		Role    string   `json:"role"`
		Auth    string   `json:"auth"`
		PerTeam bool     `json:"per_team"`
		Teams   []string `json:"teams"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &me))
	assert.Equal(t, "apikey", me.Auth)
	assert.Equal(t, "operator", me.Role)
	assert.Equal(t, "api-key ci team a", me.User)
	assert.True(t, me.PerTeam)
	assert.Equal(t, []string{"a"}, me.Teams)

	// Perimetro del team come per una persona.
	nuovo := func(nome, team string) uint {
		t.Helper()
		w := call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{Name: nome, Team: &team, Nodes: nodiKey}, admin)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		var wf dto.WorkflowResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))
		return wf.ID
	}
	wfA, wfB := nuovo("key-a", "a"), nuovo("key-b", "b")
	assert.Equal(t, http.StatusOK, call(router, http.MethodGet, fmt.Sprintf("/api/workflows/%d", wfA), nil, bearer(tokA)).Code)
	assert.Equal(t, http.StatusNotFound, call(router, http.MethodGet, fmt.Sprintf("/api/workflows/%d", wfB), nil, bearer(tokA)).Code)
	assert.Equal(t, http.StatusOK, call(router, http.MethodGet, fmt.Sprintf("/api/workflows/%d", wfB), nil, bearer(tokAll)).Code)
	assert.Equal(t, http.StatusForbidden, call(router, http.MethodGet, "/api/audit", nil, bearer(tokA)).Code)
	// Un workflow creato dal token è del suo team.
	w = call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{Name: "dal token", Nodes: nodiKey}, bearer(tokA))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var creato dto.WorkflowResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &creato))
	assert.Equal(t, "a", creato.Team)

	// Ruoli: il viewer legge e basta; nessun token della console amministra.
	assert.Equal(t, http.StatusOK, call(router, http.MethodGet, "/api/workflows", nil, bearer(tokView)).Code)
	assert.Equal(t, http.StatusForbidden, call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{Name: "no", Nodes: nodiKey}, bearer(tokView)).Code)
	code, _, _ = crea(bearer(tokAll), map[string]any{"name": "scalata", "role": "operator"})
	assert.Equal(t, http.StatusForbidden, code)
	assert.Equal(t, http.StatusForbidden, call(router, http.MethodGet, "/api/admin/backup", nil, bearer(tokAll)).Code)

	// L'audit log dice quale token.
	var ev model.AuditEvent
	require.NoError(t, db.Where("actor = ?", "api-key ci team a").Order("id DESC").First(&ev).Error)
	assert.Equal(t, "operator", ev.Role)

	// Scaduto o revocato: non vale più.
	require.NoError(t, db.Model(&model.APIKey{}).Where("id = ?", idAll).Update("expires_at", time.Now().UTC().Add(-time.Minute)).Error)
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodGet, "/api/workflows", nil, bearer(tokAll)).Code)
	assert.Equal(t, http.StatusNoContent, call(router, http.MethodDelete, fmt.Sprintf("/api/admin/api-keys/%d", idA), nil, admin).Code)
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodGet, "/api/workflows", nil, bearer(tokA)).Code)
	assert.Equal(t, http.StatusNotFound, call(router, http.MethodDelete, "/api/admin/api-keys/+1", nil, admin).Code)
}

// TestAdminSessions: l'amministratore vede le sessioni SSO aperte e le
// chiude, una o tutte quelle di una persona.
func TestAdminSessions(t *testing.T) {
	router, _, idp := oidcEnv(t)
	admin := map[string]string{"Authorization": "Bearer sso-adm"}
	idp.setUser("sara", "sara@example.com", "cm-op")
	s1, s2 := login(t, router), login(t, router)

	w := call(router, http.MethodGet, "/api/admin/sessions", nil, admin)
	require.Equal(t, http.StatusOK, w.Code)
	var out struct {
		Items []struct {
			ID      uint   `json:"id"`
			Subject string `json:"subject"`
		} `json:"items"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
	assert.NotContains(t, w.Body.String(), "refresh")
	var id uint
	for _, s := range out.Items {
		if s.Subject == "sara" {
			id = s.ID
		}
	}
	require.NotZero(t, id)
	// Un operatore con la sessione non vede le sessioni degli altri.
	assert.Equal(t, http.StatusForbidden, browser(router, http.MethodGet, "/api/admin/sessions", "", []*http.Cookie{s1}, nil).Code)

	w = call(router, http.MethodDelete, fmt.Sprintf("/api/admin/sessions/%d?all=1", id), nil, admin)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.JSONEq(t, `{"closed":2}`, w.Body.String())
	for _, s := range []*http.Cookie{s1, s2} {
		code, _ := me(t, router, []*http.Cookie{s}, nil)
		assert.Equal(t, http.StatusUnauthorized, code)
	}
}
