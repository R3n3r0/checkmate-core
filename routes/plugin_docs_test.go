package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go-va-continous-scanner/controller"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/agent"
)

type docsRunner struct{ m plugincontract.Manifest }

func (d docsRunner) Manifest() plugincontract.Manifest { return d.m }
func (d docsRunner) Runtime() pluginhost.Runtime       { return pluginhost.RuntimeSubprocess }
func (d docsRunner) Execute(context.Context, plugincontract.Input) (plugincontract.Output, error) {
	return plugincontract.Output{}, nil
}
func (d docsRunner) Close() error { return nil }

func TestPluginDocsRoute(t *testing.T) {
	gin.SetMode(gin.TestMode)
	reg := pluginhost.NewRegistry()
	for _, m := range []plugincontract.Manifest{
		{Name: "tls-check", Details: "ignorato: vince la scheda"},
		{Name: "terzo", Details: "# Plugin di terzi"},
		{Name: "muto"},
	} {
		if _, err := reg.Register(docsRunner{m}); err != nil {
			t.Fatal(err)
		}
	}
	r := gin.New()
	// Il controller riceve il decoratore, come all'avvio: agent@builtin c'è.
	NewRouteServiceImpl(r).PluginRoute(controller.NewPluginController(agent.New(reg), nil))

	cases := []struct {
		id, source, contains string
		status               int
	}{
		{"tls-check@subprocess", "docs", "#", 200},
		{"agent@builtin", "docs", "#", 200},
		{"terzo@subprocess", "manifest", "Plugin di terzi", 200},
		{"muto@subprocess", "none", "", 200},
		{"manca@subprocess", "", "", 404},
	}
	for _, c := range cases {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/plugins/"+c.id+"/docs", nil))
		if w.Code != c.status {
			t.Errorf("%s: status %d, atteso %d", c.id, w.Code, c.status)
			continue
		}
		if c.status != 200 {
			continue
		}
		var got controller.PluginDocs
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatalf("%s: %v", c.id, err)
		}
		if got.Source != c.source || !strings.Contains(got.Markdown, c.contains) {
			t.Errorf("%s: source %q, markdown %.40q", c.id, got.Source, got.Markdown)
		}
	}

	// L'elenco resta raggiungibile accanto a /:id/docs.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/plugins", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "agent@builtin") {
		t.Fatalf("elenco: %d %s", w.Code, w.Body.String())
	}
}
