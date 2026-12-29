package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// specProva e' una OpenAPI 3 con un po' di tutto: sicurezza globale, una
// operazione che la toglie, una scrittura anonima, server in http, di
// staging e interni, un $ref esterno (che non va mai seguito).
const specProva = `{
  "openapi": "3.0.3",
  "info": {"title": "Negozio", "version": "1.4"},
  "servers": [
    {"url": "/api"},
    {"url": "http://legacy.example.com/api"},
    {"url": "https://staging-api.example.com"},
    {"url": "https://10.1.2.3:8443"}
  ],
  "security": [{"bearer": []}],
  "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "Bearer", "bearerFormat": "JWT", "x-example": "eyJhbGciOiJIUzI1NiJ9.segreto"}}},
  "paths": {
    "/health": {"get": {"operationId": "health"}},
    "/secure": {"get": {"operationId": "secure"}},
    "/public": {"get": {"operationId": "public", "security": []}},
    "/items": {"post": {"operationId": "addItem", "security": [{}], "requestBody": {"content": {}}}},
    "/items/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "required": true}]}, "delete": {"security": []}},
    "/search": {"get": {"parameters": [{"$ref": "https://evil.example/param.json"}]}}
  }
}`

const introspezione = `{"data":{"__schema":{"queryType":{"name":"Query","fields":[{"name":"me"},{"name":"orders"}]},"mutationType":{"name":"Mutation","fields":[{"name":"deleteUser"}]},"subscriptionType":null,"types":[{"name":"Query"},{"name":"Mutation"},{"name":"User"}]}}}`

// sito e' un server di prova con spec, GraphQL, Swagger UI e le operazioni
// che il probe chiama. Registra i percorsi richiesti.
type sito struct {
	mu      sync.Mutex
	visti   []string
	gqlOff  bool
	headers []http.Header
}

func (s *sito) handler(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.visti = append(s.visti, r.Method+" "+r.URL.Path)
	s.headers = append(s.headers, r.Header.Clone())
	s.mu.Unlock()
	switch {
	case r.URL.Path == "/openapi.json":
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, specProva)
	case r.URL.Path == "/graphql" && r.Method == http.MethodPost && !s.gqlOff:
		corpo, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(corpo), "__schema") {
			io.WriteString(w, introspezione)
			return
		}
		io.WriteString(w, `{"data":{"__typename":"Query"}}`)
	case r.URL.Path == "/graphql" && r.Method == http.MethodGet && !s.gqlOff:
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, `<html><head><title>GraphiQL</title></head><body><div id="graphiql"></div></body></html>`)
	case r.URL.Path == "/swagger-ui/":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, `<html><body><div id="swagger-ui"></div><script src="swagger-ui-bundle.js"></script></body></html>`)
	case r.URL.Path == "/api/health":
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"status":"ok"}`)
	case r.URL.Path == "/api/secure":
		w.WriteHeader(http.StatusUnauthorized)
	case r.URL.Path == "/api/public":
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `[]`)
	default:
		// Una SPA: 200 con la pagina a qualunque percorso.
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, `<html><body>app</body></html>`)
	}
}

func esegui(t *testing.T, cfg string, dati map[string]any) plugincontract.Output {
	t.Helper()
	out, err := apisurface{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(cfg), Data: dati})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return out
}

func findingsDi(t *testing.T, out plugincontract.Output) map[string]map[string]any {
	t.Helper()
	v, ok := out.Data[plugincontract.FindingsPort]
	if !ok {
		t.Fatalf("uscita findings assente: %v", out.Data["result"])
	}
	m := map[string]map[string]any{}
	for _, x := range v.([]any) {
		f := x.(map[string]any)
		if f["kind"] != kindAPI {
			t.Errorf("kind inatteso %v", f["kind"])
		}
		m[f["key"].(string)] = f
	}
	return m
}

func chiaviDi(m map[string]map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
