package test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"go-va-continous-scanner/pluginhost"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// oidcEnv avvia il server con l'SSO puntato sul fakeIdP.
func oidcEnv(t *testing.T) (*gin.Engine, *gorm.DB, *fakeIdP) {
	router, db, idp, _ := oidcEnvCon(t, &scanFinti{})
	return router, db, idp
}

// oidcEnvCon è oidcEnv con il plugin finto dato, per i test che decidono i
// finding che riporta, e con il registry, per registrarne altri.
func oidcEnvCon(t *testing.T, scan *scanFinti) (*gin.Engine, *gorm.DB, *fakeIdP, *pluginhost.Registry) {
	idp := newFakeIdP(t)
	t.Setenv("API_TOKEN", "sso-op")
	t.Setenv("ADMIN_TOKEN", "sso-adm")
	t.Setenv("ALLOWED_HOSTS", "")
	t.Setenv("BIND_ADDR", "")
	t.Setenv("OIDC_ISSUER", idp.srv.URL)
	t.Setenv("OIDC_INSECURE_ISSUER", "1")
	t.Setenv("OIDC_CLIENT_ID", idpClient)
	t.Setenv("OIDC_CLIENT_SECRET", "segreto")
	t.Setenv("OIDC_REDIRECT_URL", "http://localhost:8080/auth/callback")
	t.Setenv("OIDC_SCOPES", "")
	t.Setenv("OIDC_ROLES_CLAIM", "")
	t.Setenv("OIDC_ADMIN_GROUPS", "cm-admin")
	t.Setenv("OIDC_OPERATOR_GROUPS", "cm-op, cm-op2")
	t.Setenv("OIDC_VIEWER_GROUPS", "cm-view")
	t.Setenv("OIDC_ALLOWED_EMAIL_DOMAINS", "")
	t.Setenv("SESSION_IDLE", "")
	t.Setenv("SESSION_MAX", "")
	t.Setenv("OIDC_REVALIDATE", "")
	t.Setenv("OIDC_POST_LOGOUT_REDIRECT_URL", "")
	t.Setenv("CHECKMATE_SECRET_KEY", "")
	t.Setenv("CHECKMATE_SECRET_KEY_FILE", filepath.Join(t.TempDir(), "secret.key"))
	router, db, registry := setupFindingsRouter(t, scan)
	return router, db, idp, registry
}

// browser manda una richiesta come la console: Host locale e, se c'è, il
// cookie di sessione.
func browser(router *gin.Engine, method, path, body string, cookies []*http.Cookie, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = "localhost:8080"
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func cookieNamed(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

var noFollow = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// startLogin fa /auth/login e passa dall'IdP: ritorna il cookie dello state e
// la URL di callback a cui l'IdP rimanda il browser.
func startLogin(t *testing.T, router *gin.Engine, next string) (*http.Cookie, *url.URL) {
	t.Helper()
	w := browser(router, http.MethodGet, "/auth/login?next="+url.QueryEscape(next), "", nil, nil)
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	state := cookieNamed(w, "checkmate_oidc")
	require.NotNil(t, state, "manca il cookie dello state")
	assert.True(t, state.HttpOnly)
	assert.Equal(t, http.SameSiteLaxMode, state.SameSite)

	resp, err := noFollow.Get(w.Header().Get("Location"))
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusFound, resp.StatusCode)
	cb, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	require.Equal(t, "/auth/callback", cb.Path)
	return state, cb
}

// login percorre tutto il flusso e ritorna il cookie di sessione.
func login(t *testing.T, router *gin.Engine) *http.Cookie {
	t.Helper()
	state, cb := startLogin(t, router, "/findings")
	w := browser(router, http.MethodGet, cb.RequestURI(), "", []*http.Cookie{state}, nil)
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	assert.Equal(t, "/findings", w.Header().Get("Location"))
	sess := cookieNamed(w, "checkmate_session")
	require.NotNil(t, sess, "manca il cookie di sessione")
	assert.True(t, sess.HttpOnly)
	assert.Equal(t, "/", sess.Path)
	assert.Equal(t, http.SameSiteLaxMode, sess.SameSite)
	assert.False(t, sess.Secure, "in sviluppo su http loopback il cookie non è Secure")
	return sess
}

func me(t *testing.T, router *gin.Engine, cookies []*http.Cookie, hdr map[string]string) (int, map[string]string) {
	t.Helper()
	w := browser(router, http.MethodGet, "/api/me", "", cookies, hdr)
	var out map[string]string
	if w.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
	}
	return w.Code, out
}

var sameOrigin = map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "http://localhost:8080"}
