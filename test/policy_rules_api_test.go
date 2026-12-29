package test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	// I fusi come nel binario del server (main.go).
	_ "time/tzdata"

	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRegolePolicyAPI: le regole le gestisce solo un amministratore, ogni
// scrittura va nell'audit log con l'attore, le regole env si vedono in
// sola lettura e la validazione risponde 400 con un messaggio chiaro.
func TestRegolePolicyAPI(t *testing.T) {
	t.Setenv("PLUGIN_SECRET_TEAMS", "NETBOX_A@a")
	router, db, idp := oidcEnv(t)
	senzaRegole(t, db)
	idp.setUser("ada", "ada@example.com", "cm-admin")
	ada := []*http.Cookie{login(t, router)}
	idp.setUser("oscar", "oscar@example.com", "cm-op")
	oscar := []*http.Cookie{login(t, router)}
	idp.setUser("vera", "vera@example.com", "cm-view")
	vera := []*http.Cookie{login(t, router)}

	scrivi := func(cookie []*http.Cookie, metodo, percorso string, body any) (int, regolaVista, string) {
		t.Helper()
		b, _ := json.Marshal(body)
		w := browser(router, metodo, percorso, string(b), cookie, sameOrigin)
		var v regolaVista
		_ = json.Unmarshal(w.Body.Bytes(), &v)
		return w.Code, v, w.Body.String()
	}
	regola := map[string]any{"name": "niente invasivi", "description": "solo con il change approvato", "team": "*", "effects": []string{"intrusive"}}

	// Solo l'amministratore: operatore e viewer con la sessione 403, il
	// token API_TOKEN 401 (come per i token API).
	for nome, c := range map[string][]*http.Cookie{"operatore": oscar, "viewer": vera} {
		code, _, _ := scrivi(c, http.MethodPost, "/api/admin/policy/rules", regola)
		assert.Equal(t, http.StatusForbidden, code, nome)
		assert.Equal(t, http.StatusForbidden, browser(router, http.MethodGet, "/api/admin/policy/rules", "", c, nil).Code, nome)
	}
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodGet, "/api/admin/policy/rules", nil, map[string]string{"Authorization": "Bearer sso-op"}).Code)

	// Validazione.
	for nome, body := range map[string]map[string]any{
		"senza nome":                {"team": "*", "effects": []string{"intrusive"}},
		"team non valido":           {"name": "x", "team": "Team A", "effects": []string{"intrusive"}},
		"effetto sconosciuto":       {"name": "x", "team": "*", "effects": []string{"net:luna"}},
		"effetto none":              {"name": "x", "team": "*", "effects": []string{"none"}},
		"origine sconosciuta":       {"name": "x", "team": "*", "origins": []string{"email"}},
		"segreto non valido":        {"name": "x", "team": "*", "secrets": []string{"NON-VALIDO"}},
		"senza condizioni":          {"name": "x", "team": "web"},
		"approvazione con bersagli": {"name": "x", "team": "*", "effects": []string{"intrusive"}, "outcome": "approvazione", "targets": []string{"a.example.com"}},
		"consenti":                  {"name": "x", "team": "*", "effects": []string{"intrusive"}, "outcome": "consenti"},
		"comuni senza tutti":        {"name": "x", "team": "web", "include_shared": true, "effects": []string{"intrusive"}},
		"descrizione lunga":         {"name": "x", "team": "*", "effects": []string{"intrusive"}, "description": strings.Repeat("d", 501)},
		"descrizione su righe":      {"name": "x", "team": "*", "effects": []string{"intrusive"}, "description": "a\nb"},
	} {
		code, _, body := scrivi(ada, http.MethodPost, "/api/admin/policy/rules", body)
		assert.Equal(t, http.StatusBadRequest, code, nome)
		assert.Contains(t, body, "regola non valida", nome)
	}
	_, _, body := scrivi(ada, http.MethodPost, "/api/admin/policy/rules", map[string]any{"name": "x", "team": "web"})
	assert.Contains(t, body, "almeno una condizione")

	// Creazione, lettura, modifica, cancellazione.
	code, v, body := scrivi(ada, http.MethodPost, "/api/admin/policy/rules", regola)
	require.Equal(t, http.StatusCreated, code, body)
	assert.Equal(t, fmt.Sprintf("db:%d", v.DBID), v.ID)
	assert.Equal(t, "db", v.Source)
	assert.True(t, v.Enabled)
	assert.Equal(t, "nega", v.Outcome)
	assert.Equal(t, "ada@example.com", v.CreatedBy)

	w := browser(router, http.MethodGet, "/api/admin/policy/rules", "", ada, nil)
	require.Equal(t, http.StatusOK, w.Code)
	var lista struct {
		Items []regolaVista `json:"items"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &lista))
	require.Len(t, lista.Items, 2)
	assert.Equal(t, "env:PLUGIN_SECRET_TEAMS:NETBOX_A", lista.Items[0].ID)
	assert.Equal(t, "env", lista.Items[0].Source)
	assert.True(t, lista.Items[0].ReadOnly)
	assert.Equal(t, []string{"a"}, lista.Items[0].ExceptTeams)
	assert.Equal(t, v.ID, lista.Items[1].ID)

	// Le regole env non si toccano.
	code, _, _ = scrivi(ada, http.MethodPut, "/api/admin/policy/rules/env:PLUGIN_SECRET_TEAMS:NETBOX_A", regola)
	assert.Equal(t, http.StatusConflict, code)
	assert.Equal(t, http.StatusConflict, browser(router, http.MethodDelete, "/api/admin/policy/rules/env:PLUGIN_SECRET_TEAMS:NETBOX_A", "", ada, sameOrigin).Code)

	agg := map[string]any{"name": "niente invasivi dall'AI", "team": "*", "effects": []string{"intrusive"}, "origins": []string{"agente"}, "enabled": false}
	code, v2, body := scrivi(ada, http.MethodPut, "/api/admin/policy/rules/"+v.ID, agg)
	require.Equal(t, http.StatusOK, code, body)
	assert.False(t, v2.Enabled)
	assert.Equal(t, []string{"agente"}, v2.Origins)
	assert.Equal(t, "ada@example.com", v2.UpdatedBy)
	code, _, _ = scrivi(ada, http.MethodPut, fmt.Sprintf("/api/admin/policy/rules/%d", v.DBID), map[string]any{"name": "x", "team": "*"})
	assert.Equal(t, http.StatusBadRequest, code)
	code, _, _ = scrivi(ada, http.MethodPut, "/api/admin/policy/rules/99999", agg)
	assert.Equal(t, http.StatusNotFound, code)
	assert.Equal(t, http.StatusNotFound, browser(router, http.MethodDelete, "/api/admin/policy/rules/+1", "", ada, sameOrigin).Code)

	assert.Equal(t, http.StatusNoContent, browser(router, http.MethodDelete, fmt.Sprintf("/api/admin/policy/rules/%d", v.DBID), "", ada, sameOrigin).Code)
	assert.Equal(t, http.StatusNotFound, browser(router, http.MethodDelete, fmt.Sprintf("/api/admin/policy/rules/%d", v.DBID), "", ada, sameOrigin).Code)

	// Audit: ogni scrittura, con l'attore e l'ID.
	for _, atteso := range []struct {
		metodo string
		stato  int
	}{{http.MethodPost, http.StatusCreated}, {http.MethodPut, http.StatusOK}, {http.MethodDelete, http.StatusNoContent}} {
		var ev model.AuditEvent
		require.NoError(t, db.Where("method = ? AND path LIKE ? AND status = ?", atteso.metodo, "/api/admin/policy/rules%", atteso.stato).Order("id DESC").First(&ev).Error, atteso.metodo)
		assert.Equal(t, "ada@example.com", ev.Actor, atteso.metodo)
		assert.Equal(t, "admin", ev.Role, atteso.metodo)
	}
	var negato model.AuditEvent
	require.NoError(t, db.Where("method = ? AND path = ? AND status = ?", http.MethodPost, "/api/admin/policy/rules", http.StatusForbidden).Order("id DESC").First(&negato).Error)
}
