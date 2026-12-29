package test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Con l'SSO: viewer legge ma non scrive (403), operator e admin scrivono, e
// ogni scrittura finisce nell'audit log con l'utente.
func TestAssetsRuoliSSO(t *testing.T) {
	router, db, idp := oidcEnv(t)
	db.Exec("DELETE FROM asset_meta")
	t.Cleanup(func() { db.Exec("DELETE FROM asset_meta") })
	body := `{"host":"10.9.1.1","owner":"team-a","tags":["dmz"],"criticality":"high"}`

	idp.setUser("vera", "vera@example.com", "cm-view")
	viewer := []*http.Cookie{login(t, router)}
	assert.Equal(t, http.StatusOK, browser(router, http.MethodGet, "/api/assets", "", viewer, nil).Code)
	w := browser(router, http.MethodPost, "/api/assets", body, viewer, sameOrigin)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	idp.setUser("otto", "otto@example.com", "cm-op")
	op := []*http.Cookie{login(t, router)}
	w = browser(router, http.MethodPost, "/api/assets", body, op, sameOrigin)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	a := decodeAsset(t, w.Body.Bytes())
	assert.Equal(t, "otto@example.com", a.UpdatedBy)
	// Senza Origin la sessione non basta per scrivere (CSRF).
	w = browser(router, http.MethodPut, fmt.Sprintf("/api/assets/%d", a.ID), body, op, nil)
	assert.Equal(t, http.StatusForbidden, w.Code)
	w = browser(router, http.MethodPut, fmt.Sprintf("/api/assets/%d", a.ID), body, viewer, sameOrigin)
	assert.Equal(t, http.StatusForbidden, w.Code)
	w = browser(router, http.MethodDelete, fmt.Sprintf("/api/assets/%d", a.ID), "", viewer, sameOrigin)
	assert.Equal(t, http.StatusForbidden, w.Code)

	idp.setUser("ada", "ada@example.com", "cm-admin")
	admin := []*http.Cookie{login(t, router)}
	w = browser(router, http.MethodPut, fmt.Sprintf("/api/assets/%d", a.ID), `{"host":"10.9.1.1","owner":"team-b"}`, admin, sameOrigin)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "ada@example.com", decodeAsset(t, w.Body.Bytes()).UpdatedBy)

	// Senza credenziali: 401 anche in lettura.
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodGet, "/api/assets", nil, nil).Code)

	w = call(router, http.MethodGet, "/api/audit?size=50", nil, map[string]string{"Authorization": "Bearer sso-adm"})
	require.Equal(t, http.StatusOK, w.Code)
	var page dto.AuditPage
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
	found := map[string]string{}
	for _, e := range page.Items {
		if e.User != "" && strings.HasPrefix(e.Path, "/api/assets") {
			found[e.User+" "+e.Method+" "+e.Path] = fmt.Sprintf("%s %d %s", e.Role, e.Status, e.TargetID)
		}
	}
	assert.Equal(t, "viewer 403 ", found["vera@example.com POST /api/assets"])
	assert.Equal(t, "operator 201 ", found["otto@example.com POST /api/assets"])
	assert.Equal(t, fmt.Sprintf("admin 200 %d", a.ID), found[fmt.Sprintf("ada@example.com PUT /api/assets/%d", a.ID)])
}
