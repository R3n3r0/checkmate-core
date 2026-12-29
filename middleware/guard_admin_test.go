package middleware

import (
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"
)

// AdminOnly riserva all'admin le operazioni sui plugin e le modifiche alle
// impostazioni; la lettura delle impostazioni resta a tutti i ruoli.
func TestAdminOnly(t *testing.T) {
	casi := []struct {
		method, path string
		admin        bool
	}{
		{http.MethodGet, "/api/settings/llm", false},
		{http.MethodHead, "/api/settings/llm", false},
		{http.MethodPut, "/api/settings/llm", true},
		{http.MethodPost, "/api/settings/llm/test", true},
		{http.MethodDelete, "/api/settings/llm", true},
		{http.MethodPost, "/api/plugins/install", true},
		{http.MethodDelete, "/api/plugins/x@so", true},
		{http.MethodPost, "/api/workflows", false},
		{http.MethodPut, "/api/settingsx", false},
		{http.MethodPut, "/api/plugins/lan@subprocess/capabilities", true},
		{http.MethodPost, "/api/plugins/lan@subprocess/capabilities", true},
		{http.MethodGet, "/api/plugins/lan@subprocess/capabilities", false},
		{http.MethodPost, "/api/approvals/3/decision", false},
	}
	for _, c := range casi {
		if got := AdminOnly(c.method, c.path); got != c.admin {
			t.Errorf("AdminOnly(%s %s) = %v, atteso %v", c.method, c.path, got, c.admin)
		}
	}
}

// I link firmati delle approvazioni passano Guard senza credenziale, ma con
// i controlli di Host, Origin e tipo del body; le altre route no.
func TestGuardPublicAPI(t *testing.T) {
	cfg := Config{AllowedHosts: LoopbackHosts, Token: "s3cret", Public: PublicAPI}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(Guard(cfg))
	ok := func(c *gin.Context) { c.Status(http.StatusOK) }
	r.POST("/api/approval-links/decide", ok)
	r.GET("/api/approval-links/decide", ok)
	r.POST("/api/approvals/1/decision", ok)
	json := map[string]string{"Content-Type": "application/json"}
	for _, c := range []struct {
		method, path, body string
		hdr                map[string]string
		want               int
	}{
		{http.MethodPost, "/api/approval-links/decide", `{}`, json, http.StatusOK},
		{http.MethodGet, "/api/approval-links/decide", "", nil, http.StatusUnauthorized},
		{http.MethodPost, "/api/approvals/1/decision", `{}`, json, http.StatusUnauthorized},
		{http.MethodPost, "/api/approval-links/decide", `x`, map[string]string{"Content-Type": "text/plain"}, http.StatusUnsupportedMediaType},
		{http.MethodPost, "/api/approval-links/decide", `{}`, map[string]string{"Content-Type": "application/json", "Origin": "https://evil.example"}, http.StatusForbidden},
		{http.MethodPost, "/api/approval-links/decide", `{}`, map[string]string{"Content-Type": "application/json", "Host": "evil.example"}, http.StatusForbidden},
	} {
		if got := do(r, c.method, c.path, c.body, c.hdr); got != c.want {
			t.Errorf("%s %s %v: %d, atteso %d", c.method, c.path, c.hdr, got, c.want)
		}
	}
}
