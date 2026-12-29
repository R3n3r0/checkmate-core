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

func TestOIDCLogin(t *testing.T) {
	router, db, idp := oidcEnv(t)

	w := browser(router, http.MethodGet, "/auth/config", "", nil, nil)
	require.Equal(t, http.StatusOK, w.Code)
	assert.JSONEq(t, `{"oidc":true}`, w.Body.String())

	code, _ := me(t, router, nil, nil)
	assert.Equal(t, http.StatusUnauthorized, code, "senza sessione /api/me chiede l'autenticazione")

	idp.setUser("alice", "alice@example.com", "altro", "cm-admin")
	sess := login(t, router)
	code, body := me(t, router, []*http.Cookie{sess}, nil)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, map[string]string{"user": "Utente alice", "email": "alice@example.com", "role": "admin", "auth": "oidc"}, body)

	var u model.User
	require.NoError(t, db.Where("issuer = ? AND subject = ?", idp.srv.URL, "alice").Take(&u).Error)
	assert.Equal(t, "admin", u.Role)
	assert.False(t, u.LastLogin.IsZero())

	// Nel database c'è solo l'hash dell'id di sessione.
	var leaked int64
	db.Model(&model.Session{}).Where("token_hash = ?", sess.Value).Count(&leaked)
	assert.Zero(t, leaked)

	// Un secondo login aggiorna l'utente invece di duplicarlo.
	idp.setUser("alice", "alice@example.com", "cm-view")
	login(t, router)
	var n int64
	db.Model(&model.User{}).Where("issuer = ? AND subject = ?", idp.srv.URL, "alice").Count(&n)
	assert.Equal(t, int64(1), n)
	require.NoError(t, db.Where("issuer = ? AND subject = ?", idp.srv.URL, "alice").Take(&u).Error)
	assert.Equal(t, "viewer", u.Role)
}

func TestOIDCStateAndNonce(t *testing.T) {
	router, _, idp := oidcEnv(t)
	idp.setUser("bob", "bob@example.com", "cm-op")

	// State della query diverso da quello del cookie (login CSRF).
	state, cb := startLogin(t, router, "/")
	forged := *state
	forged.Value = "altro-state"
	w := browser(router, http.MethodGet, cb.RequestURI(), "", []*http.Cookie{&forged}, nil)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Nil(t, cookieNamed(w, "checkmate_session"))

	// Senza il cookie dello state.
	w = browser(router, http.MethodGet, cb.RequestURI(), "", nil, nil)
	assert.Equal(t, http.StatusBadRequest, w.Code)

	// Lo state vale una volta sola: il callback buono, ripetuto, fallisce.
	state, cb = startLogin(t, router, "/")
	w = browser(router, http.MethodGet, cb.RequestURI(), "", []*http.Cookie{state}, nil)
	require.Equal(t, http.StatusFound, w.Code)
	w = browser(router, http.MethodGet, cb.RequestURI(), "", []*http.Cookie{state}, nil)
	assert.Equal(t, http.StatusBadRequest, w.Code, "replay del callback")

	// ID token con un nonce diverso da quello del login.
	idp.mu.Lock()
	idp.badNonce = "nonce-di-un-altro-login"
	idp.mu.Unlock()
	state, cb = startLogin(t, router, "/")
	w = browser(router, http.MethodGet, cb.RequestURI(), "", []*http.Cookie{state}, nil)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "nonce")
	assert.Nil(t, cookieNamed(w, "checkmate_session"))

	// Errore dall'IdP e open redirect.
	w = browser(router, http.MethodGet, "/auth/callback?error=access_denied&error_description=%3Cscript%3E", "", nil, nil)
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.NotContains(t, w.Body.String(), "<script>")
	idp.mu.Lock()
	idp.badNonce = ""
	idp.mu.Unlock()
	for _, next := range []string{"//evil.example/x", "/\t/evil.example", "/\\evil.example", "/ok\n"} {
		state, cb = startLogin(t, router, next)
		w = browser(router, http.MethodGet, cb.RequestURI(), "", []*http.Cookie{state}, nil)
		require.Equal(t, http.StatusFound, w.Code)
		assert.Equal(t, "/", w.Header().Get("Location"), "next=%q", next)
	}
}

func TestOIDCRoles(t *testing.T) {
	router, _, idp := oidcEnv(t)

	// Nessun gruppo autorizzato: 403 con un messaggio chiaro, niente sessione.
	idp.setUser("carol", "carol@example.com", "marketing")
	state, cb := startLogin(t, router, "/")
	w := browser(router, http.MethodGet, cb.RequestURI(), "", []*http.Cookie{state}, nil)
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Contains(t, w.Body.String(), "gruppi autorizzati")
	assert.Nil(t, cookieNamed(w, "checkmate_session"))

	// viewer: legge, non scrive.
	idp.setUser("dave", "dave@example.com", "cm-view")
	viewer := []*http.Cookie{login(t, router)}
	_, body := me(t, router, viewer, nil)
	assert.Equal(t, "viewer", body["role"])
	assert.Equal(t, http.StatusOK, browser(router, http.MethodGet, "/api/workflows", "", viewer, nil).Code)
	w = browser(router, http.MethodPost, "/api/workflows", `{}`, viewer, sameOrigin)
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Contains(t, w.Body.String(), "viewer")

	// operator: scrive, ma non installa né disinstalla plugin.
	idp.setUser("erin", "erin@example.com", "cm-op2", "cm-view")
	operator := []*http.Cookie{login(t, router)}
	_, body = me(t, router, operator, nil)
	assert.Equal(t, "operator", body["role"])
	w = browser(router, http.MethodPost, "/api/workflows", `{}`, operator, sameOrigin)
	assert.NotContains(t, []int{401, 403}, w.Code, "l'operatore passa Guard: %s", w.Body.String())
	assert.Equal(t, http.StatusForbidden,
		browser(router, http.MethodPost, "/api/plugins/install-repo", `{"repo_url":"https://example.com/x.git"}`, operator, sameOrigin).Code)
	assert.Equal(t, http.StatusForbidden, browser(router, http.MethodDelete, "/api/plugins/x@so", "", operator, sameOrigin).Code)

	// admin: passa Guard anche sui plugin (il plugin non c'è).
	idp.setUser("frank", "frank@example.com", "cm-admin")
	admin := []*http.Cookie{login(t, router)}
	w = browser(router, http.MethodDelete, "/api/plugins/x@so", "", admin, sameOrigin)
	assert.NotContains(t, []int{401, 403}, w.Code, w.Body.String())

	// L'audit log registra utente e ruolo.
	w = call(router, http.MethodGet, "/api/audit?size=20", nil, map[string]string{"Authorization": "Bearer sso-adm"})
	require.Equal(t, http.StatusOK, w.Code)
	var page dto.AuditPage
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
	found := map[string]string{}
	for _, e := range page.Items {
		if e.User != "" {
			found[e.User+" "+e.Method+" "+e.Path] = fmt.Sprintf("%s %d", e.Role, e.Status)
		}
	}
	assert.Equal(t, "viewer 403", found["dave@example.com POST /api/workflows"])
	assert.Equal(t, "operator 403", found["erin@example.com DELETE /api/plugins/x@so"])
	assert.Contains(t, found, "frank@example.com DELETE /api/plugins/x@so")
}
