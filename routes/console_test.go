package routes

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/gin-gonic/gin"
)

func TestConsoleRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/plugins", func(c *gin.Context) { c.JSON(http.StatusOK, []string{}) })
	consoleRoutes(r, fstest.MapFS{
		"index.html":       {Data: []byte("<!doctype html><div id=root></div>")},
		"favicon.svg":      {Data: []byte("<svg/>")},
		"assets/app-1.js":  {Data: []byte("console.log(1)")},
		"assets/app-1.css": {Data: []byte("body{}")},
	})

	cases := []struct {
		method, path string
		status       int
		ctype, body  string
	}{
		{"GET", "/", 200, "text/html", "id=root"},
		{"GET", "/findings", 200, "text/html", "id=root"},
		{"GET", "/workflows/3", 200, "text/html", "id=root"},
		{"GET", "/assets/app-1.js", 200, "javascript", "console.log"},
		{"GET", "/assets/app-1.css", 200, "text/css", "body"},
		{"GET", "/assets/manca.js", 404, "", ""},
		{"GET", "/favicon.svg", 200, "image/svg", "<svg"},
		{"GET", "/api/plugins", 200, "json", "[]"},
		// Un percorso sconosciuto sotto /api resta un 404 JSON, non la SPA.
		{"GET", "/api/inesistente", 404, "json", "endpoint inesistente"},
		{"GET", "/docs/manca", 404, "", ""},
		{"POST", "/findings", 404, "", ""},
	}
	for _, c := range cases {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(c.method, c.path, nil))
		if w.Code != c.status {
			t.Errorf("%s %s: status %d, atteso %d", c.method, c.path, w.Code, c.status)
			continue
		}
		if c.ctype != "" && !strings.Contains(w.Header().Get("Content-Type"), c.ctype) {
			t.Errorf("%s %s: content-type %q, atteso %q", c.method, c.path, w.Header().Get("Content-Type"), c.ctype)
		}
		if c.body != "" && !strings.Contains(w.Body.String(), c.body) {
			t.Errorf("%s %s: body %q non contiene %q", c.method, c.path, w.Body.String(), c.body)
		}
	}
}
