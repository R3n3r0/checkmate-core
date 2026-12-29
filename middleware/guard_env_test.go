package middleware

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestFromEnv(t *testing.T) {
	t.Setenv("API_TOKEN", "")
	t.Setenv("ALLOWED_HOSTS", "")
	t.Setenv("ADMIN_TOKEN", "")
	if _, err := FromEnv("127.0.0.1", false); err != nil {
		t.Fatalf("loopback senza token deve partire: %v", err)
	}
	if _, err := FromEnv("0.0.0.0", false); err == nil {
		t.Fatal("bind pubblico senza token deve essere rifiutato")
	}
	t.Setenv("API_TOKEN", "t")
	if _, err := FromEnv("0.0.0.0", false); err == nil {
		t.Fatal("bind pubblico senza ALLOWED_HOSTS deve essere rifiutato")
	}
	t.Setenv("ALLOWED_HOSTS", "scanner.lan, 10.0.0.5")
	cfg, err := FromEnv("0.0.0.0", false)
	if err != nil || len(cfg.AllowedHosts) != 2 || cfg.AllowedHosts[0] != "scanner.lan" {
		t.Fatalf("cfg=%+v err=%v", cfg, err)
	}
	t.Setenv("ADMIN_TOKEN", "t")
	if _, err := FromEnv("0.0.0.0", false); err == nil {
		t.Fatal("ADMIN_TOKEN uguale ad API_TOKEN deve essere rifiutato")
	}
}

func TestBodyLimit(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(BodyLimit("/api/plugins/install"))
	read := func(c *gin.Context) {
		if _, err := io.ReadAll(c.Request.Body); err != nil {
			c.Status(http.StatusRequestEntityTooLarge)
			return
		}
		c.Status(http.StatusOK)
	}
	r.POST("/api/x", read)
	r.POST("/api/plugins/install", read)

	big := strings.Repeat("x", MaxJSONBody+1)
	cases := []struct {
		path    string
		body    string
		chunked bool
		want    int
	}{
		{"/api/x", "{}", false, 200},
		{"/api/x", big, false, 413},
		{"/api/x", big, true, 413}, // senza Content-Length il tetto vale alla lettura
		{"/api/plugins/install", big, false, 200},
	}
	for _, c := range cases {
		req := httptest.NewRequest("POST", c.path, strings.NewReader(c.body))
		if c.chunked {
			req.ContentLength = -1
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != c.want {
			t.Errorf("%s len=%d chunked=%v: status %d, atteso %d", c.path, len(c.body), c.chunked, w.Code, c.want)
		}
	}
}

func TestSecurityHeaders(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(SecurityHeaders())
	r.GET("/", func(c *gin.Context) { c.Status(200) })
	r.GET("/docs/index.html", func(c *gin.Context) { c.Status(200) })

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Header().Get("X-Frame-Options") != "DENY" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("header della console mancanti: %v", w.Header())
	}
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/docs/index.html", nil))
	if csp := w.Header().Get("Content-Security-Policy"); csp != docsCSP || !strings.Contains(csp, "connect-src 'self'") {
		t.Fatalf("Swagger ha la sua CSP, con script in linea ma solo verso il server: %q", csp)
	}
}
