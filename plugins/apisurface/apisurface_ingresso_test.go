package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestURLDaFindingHTTPExposure(t *testing.T) {
	s := &sito{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/app/custom-openapi.json" {
			r.URL.Path = "/openapi.json"
		}
		s.handler(w, r)
	}))
	defer srv.Close()
	fs := []any{
		map[string]any{"kind": "http-header", "asset": "https://altro.example", "key": "x"},
		map[string]any{"kind": "http-exposure", "asset": srv.URL + "/app", "key": "/custom-openapi.json"},
		map[string]any{"kind": "http-exposure", "asset": srv.URL + "/app", "key": "/.git/HEAD"},
	}
	out := esegui(t, `{"spec_paths":["/nulla.json"],"graphql":false,"docs_ui":false}`, map[string]any{"url": fs})
	if _, ok := findingsDi(t, out)["spec/app/custom-openapi.json"]; !ok {
		t.Errorf("la spec vista da http-exposure non e' stata letta: %v", out.Data["result"])
	}
	if _, err := (apisurface{}).Execute(context.Background(), plugincontract.Input{Data: map[string]any{"url": []any{"x"}}}); err == nil {
		t.Error("lista senza finding accettata")
	}
}

func TestEndpointInIngresso(t *testing.T) {
	s := &sito{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v9/openapi-custom.json":
			r.URL.Path = "/openapi.json"
		case "/gql/graphql":
			r.URL.Path = "/graphql"
		case "/openapi.json", "/graphql":
			r.URL.Path = "/nulla"
		}
		s.handler(w, r)
	}))
	defer srv.Close()
	ep := []any{srv.URL + "/v9/openapi-custom.json?x=1", map[string]any{"url": "/gql/graphql"}, "https://altro.example/openapi.json", "/static/app.js"}
	out := esegui(t, `{"url":"`+srv.URL+`","docs_ui":false}`, map[string]any{"endpoints": ep})
	fs := findingsDi(t, out)
	if _, ok := fs["spec/v9/openapi-custom.json"]; !ok {
		t.Errorf("spec dagli endpoint non letta: %v", chiaviDi(fs))
	}
	if _, ok := fs["graphql/introspection"]; !ok {
		t.Errorf("GraphQL dagli endpoint non provato: %v", chiaviDi(fs))
	}
}
