package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go-va-continous-scanner/model"
)

func TestRoleOf(t *testing.T) {
	cfg := Config{Token: "op", AdminToken: "adm"}
	for hdr, want := range map[string]string{
		"Bearer adm":   model.RoleAdmin,
		"bearer op":    model.RoleOperator,
		"Bearer op ":   model.RoleOperator,
		"Bearer altro": model.RoleAnonymous,
		"adm":          model.RoleAnonymous,
		"":             model.RoleAnonymous,
	} {
		if got := RoleOf(cfg, hdr); got != want {
			t.Errorf("RoleOf(%q) = %s, atteso %s", hdr, got, want)
		}
	}
	// Senza token configurati nessuno è admin od operatore, nemmeno con un
	// header vuoto che "combacia" con un token vuoto.
	if got := RoleOf(Config{}, "Bearer "); got != model.RoleAnonymous {
		t.Errorf("senza token: %s", got)
	}
}

// TestAuditRecordsRejected verifica che Audit, messo prima di Guard, registri
// anche le richieste che Guard rifiuta, con ruolo, stato e target, e che
// ignori letture e percorsi fuori da /api.
func TestAuditRecordsRejected(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := Config{Token: "op", AdminToken: "adm", Admin: PluginAdmin, AllowedHosts: LoopbackHosts}
	var got []model.AuditEvent
	r := gin.New()
	r.Use(Audit(cfg, func(e model.AuditEvent) { got = append(got, e) }), Guard(cfg))
	ok := func(c *gin.Context) { c.Status(http.StatusNoContent) }
	r.DELETE("/api/plugins/:id", ok)
	r.POST("/api/workflows/:id/run", ok)
	r.GET("/api/workflows", ok)
	r.POST("/fuori", ok)

	send := func(method, path, token string) {
		req := httptest.NewRequest(method, path, strings.NewReader(""))
		req.Host = "localhost"
		req.RemoteAddr = "127.0.0.1:5555"
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		r.ServeHTTP(httptest.NewRecorder(), req)
	}
	send(http.MethodDelete, "/api/plugins/x@subprocess", "op") // operatore su route admin: 401
	send(http.MethodDelete, "/api/plugins/x@subprocess", "adm")
	send(http.MethodPost, "/api/workflows/7/run", "op")
	send(http.MethodPost, "/api/workflows/7/run", "")
	send(http.MethodGet, "/api/workflows", "op")
	send(http.MethodPost, "/fuori", "")

	want := []struct {
		status int
		role   string
		target string
	}{
		{http.StatusUnauthorized, model.RoleOperator, "x@subprocess"},
		{http.StatusNoContent, model.RoleAdmin, "x@subprocess"},
		{http.StatusNoContent, model.RoleOperator, "7"},
		{http.StatusUnauthorized, model.RoleAnonymous, "7"},
	}
	if len(got) != len(want) {
		t.Fatalf("eventi registrati %d, attesi %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		e := got[i]
		if e.Status != w.status || e.Role != w.role || e.TargetID != w.target {
			t.Errorf("evento %d: %+v, atteso %+v", i, e, w)
		}
		if e.RemoteAddr != "127.0.0.1" || e.At.IsZero() || e.Method == "" || !strings.HasPrefix(e.Path, "/api/") {
			t.Errorf("evento %d incompleto: %+v", i, e)
		}
	}
}
