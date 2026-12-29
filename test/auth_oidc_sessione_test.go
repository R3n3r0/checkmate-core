package test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOIDCSessionLifecycle(t *testing.T) {
	router, db, idp := oidcEnv(t)
	idp.setUser("gina", "gina@example.com", "cm-op")

	// Scadenza per inattività.
	sess := login(t, router)
	require.NoError(t, db.Model(&model.Session{}).Where("subject = ?", "gina").
		Update("last_seen", time.Now().UTC().Add(-9*time.Hour)).Error)
	code, _ := me(t, router, []*http.Cookie{sess}, nil)
	assert.Equal(t, http.StatusUnauthorized, code, "sessione inattiva oltre SESSION_IDLE")

	// Scadenza assoluta, anche se usata di recente.
	sess = login(t, router)
	require.NoError(t, db.Model(&model.Session{}).Where("subject = ?", "gina").
		Update("expires_at", time.Now().UTC().Add(-time.Minute)).Error)
	code, _ = me(t, router, []*http.Cookie{sess}, nil)
	assert.Equal(t, http.StatusUnauthorized, code, "sessione oltre SESSION_MAX")

	// Logout: serve una POST same-origin, poi la sessione non vale più.
	sess = login(t, router)
	cookies := []*http.Cookie{sess}
	code, _ = me(t, router, cookies, nil)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, http.StatusForbidden, browser(router, http.MethodPost, "/auth/logout", "", cookies, map[string]string{"Origin": "https://evil.example"}).Code)
	assert.Equal(t, http.StatusForbidden, browser(router, http.MethodPost, "/auth/logout", "", cookies, nil).Code)
	code, _ = me(t, router, cookies, nil)
	require.Equal(t, http.StatusOK, code, "un logout cross-origin non chiude la sessione")
	w := browser(router, http.MethodPost, "/auth/logout", "", cookies, sameOrigin)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	// Logout anche presso l'IdP (RP-initiated logout), con l'ID token del
	// login come hint e il ritorno alla console.
	var out struct {
		LogoutURL string `json:"logout_url"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
	lu, err := url.Parse(out.LogoutURL)
	require.NoError(t, err)
	assert.Equal(t, idp.srv.URL+"/logout", lu.Scheme+"://"+lu.Host+lu.Path)
	assert.Equal(t, idpClient, lu.Query().Get("client_id"))
	assert.Equal(t, "http://localhost:8080/", lu.Query().Get("post_logout_redirect_uri"))
	assert.Equal(t, 3, len(strings.Split(lu.Query().Get("id_token_hint"), ".")), "id_token_hint è l'ID token del login")
	cleared := cookieNamed(w, "checkmate_session")
	require.NotNil(t, cleared)
	assert.Less(t, cleared.MaxAge, 0)
	code, _ = me(t, router, cookies, nil)
	assert.Equal(t, http.StatusUnauthorized, code, "dopo il logout")
	var left int64
	db.Model(&model.Session{}).Where("subject = ?", "gina").Count(&left)
	assert.Zero(t, left)
}

// TestOIDCRevalidate: una sessione aperta si ricontrolla con l'IdP ogni
// OIDC_REVALIDATE. Ruolo e team seguono i gruppi di oggi; chi esce dai
// gruppi, o è disabilitato presso l'IdP, perde la sessione senza aspettare
// SESSION_MAX. I token dell'IdP nel database sono cifrati.
func TestOIDCRevalidate(t *testing.T) {
	t.Setenv("OIDC_TEAM_GROUP_PREFIX", "team-")
	router, db, idp := oidcEnv(t)
	idp.setUser("rita", "rita@example.com", "cm-op", "team-a")
	cookies := []*http.Cookie{login(t, router)}

	var sess model.Session
	require.NoError(t, db.Where("subject = ?", "rita").First(&sess).Error)
	assert.True(t, strings.HasPrefix(sess.RefreshToken, "v1:"), "refresh token cifrato: %.12s", sess.RefreshToken)
	assert.NotContains(t, sess.RefreshToken, "rt-")
	assert.NotContains(t, sess.IDToken, "eyJ")
	invecchia := func() {
		t.Helper()
		vecchio := time.Now().UTC().Add(-16 * time.Minute)
		require.NoError(t, db.Model(&model.Session{}).Where("subject = ?", "rita").
			Updates(map[string]any{"created_at": vecchio, "revalidated_at": vecchio}).Error)
	}
	ruolo := func() (int, string, string) {
		t.Helper()
		w := browser(router, http.MethodGet, "/api/me", "", cookies, nil)
		var out struct {
			Role  string   `json:"role"`
			Teams []string `json:"teams"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out.Role, strings.Join(out.Teams, ",")
	}

	// Prima della scadenza non si chiede nulla all'IdP.
	code, role, teams := ruolo()
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, "operator", role)
	assert.Equal(t, "a", teams)
	assert.Zero(t, idp.rinnovi)

	// Cambio di gruppi presso l'IdP: al ricontrollo valgono.
	idp.setUser("rita", "rita@example.com", "cm-view", "team-b")
	invecchia()
	code, role, teams = ruolo()
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, "viewer", role)
	assert.Equal(t, "b", teams)
	assert.Equal(t, 1, idp.rinnovi)
	// Il ricontrollo vale per OIDC_REVALIDATE: la richiesta dopo non rinnova.
	_, _, _ = ruolo()
	assert.Equal(t, 1, idp.rinnovi)

	// Fuori da tutti i gruppi di checkmate: sessione chiusa.
	idp.setUser("rita", "rita@example.com", "altro")
	invecchia()
	code, _, _ = ruolo()
	assert.Equal(t, http.StatusUnauthorized, code)
	var n int64
	db.Model(&model.Session{}).Where("subject = ?", "rita").Count(&n)
	assert.Zero(t, n)

	// Utente disabilitato presso l'IdP: il rinnovo è rifiutato.
	idp.setUser("rita", "rita@example.com", "cm-op")
	cookies = []*http.Cookie{login(t, router)}
	idp.disabilita("rita")
	invecchia()
	code, _, _ = ruolo()
	assert.Equal(t, http.StatusUnauthorized, code)
}

func TestOIDCCSRF(t *testing.T) {
	router, _, idp := oidcEnv(t)
	idp.setUser("hank", "hank@example.com", "cm-admin")
	cookies := []*http.Cookie{login(t, router)}

	for name, hdr := range map[string]map[string]string{
		"origin estraneo":       {"Origin": "https://evil.example"},
		"cross-site":            {"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"},
		"same-site":             {"Sec-Fetch-Site": "same-site", "Origin": "https://sub.localhost:8080"},
		"nessuna provenienza":   {},
		"origin altra porta":    {"Origin": "http://localhost:3000"},
		"origin null (sandbox)": {"Origin": "null"},
	} {
		w := browser(router, http.MethodPost, "/api/workflows", `{"name":"csrf"}`, cookies, hdr)
		assert.Equal(t, http.StatusForbidden, w.Code, "%s: %s", name, w.Body.String())
	}
	// Una simple request no-cors (text/plain) non passa comunque.
	w := browser(router, http.MethodPost, "/api/workflows", `{"name":"csrf"}`, cookies,
		map[string]string{"Content-Type": "text/plain", "Sec-Fetch-Site": "same-origin"})
	assert.Equal(t, http.StatusUnsupportedMediaType, w.Code)
}

// TestOIDCTokenUnchanged verifica che con l'SSO attivo i token Bearer
// funzionino come prima.
func TestOIDCTokenUnchanged(t *testing.T) {
	router, _, _ := oidcEnv(t)
	op := map[string]string{"Authorization": "Bearer sso-op"}
	adm := map[string]string{"Authorization": "Bearer sso-adm"}

	code, body := me(t, router, nil, op)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, map[string]string{"user": "api-token", "email": "", "role": "operator", "auth": "token"}, body)
	code, body = me(t, router, nil, adm)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, "admin", body["role"])

	// Il token non ha bisogno di Origin: non parte da solo dal browser.
	assert.Equal(t, http.StatusOK, call(router, http.MethodGet, "/api/workflows", nil, op).Code)
	w := call(router, http.MethodPost, "/api/workflows", map[string]string{}, op)
	assert.NotContains(t, []int{401, 403}, w.Code)
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodDelete, "/api/plugins/x@so", nil, op).Code)
	assert.NotContains(t, []int{401, 403}, call(router, http.MethodDelete, "/api/plugins/x@so", nil, adm).Code)
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodGet, "/api/workflows", nil, map[string]string{"Authorization": "Bearer nope"}).Code)
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodGet, "/api/workflows", nil, nil).Code)
}

// TestAuthConfigWithoutOIDC: senza SSO /auth/config dice oidc=false e
// /api/me descrive l'accesso locale.
func TestAuthConfigWithoutOIDC(t *testing.T) {
	t.Setenv("OIDC_ISSUER", "")
	t.Setenv("API_TOKEN", "")
	t.Setenv("ADMIN_TOKEN", "")
	router, _, _ := setupFindingsRouter(t, &scanFinti{})
	w := browser(router, http.MethodGet, "/auth/config", "", nil, nil)
	assert.JSONEq(t, `{"oidc":false}`, w.Body.String())
	assert.Equal(t, http.StatusNotFound, browser(router, http.MethodGet, "/auth/login", "", nil, nil).Code)
	code, body := me(t, router, nil, nil)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, map[string]string{"user": "", "email": "", "role": "admin", "auth": "none"}, body)
}
