package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRisposteSpenteDiDefault(t *testing.T) {
	srv := httptest.NewServer(conHeader(map[string]string{"Server": "nginx/1.25.3"}))
	t.Cleanup(srv.Close)
	out := esegui(t, fmt.Sprintf(`{"url":%q}`, srv.URL), nil)
	if _, c := out.Data["responses"]; c {
		t.Fatal("senza emit_responses la porta responses non deve esistere")
	}
}

func TestRisposteAccese(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "nginx/1.25.3")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>ciao</body></html>"))
	}))
	t.Cleanup(srv.Close)
	out := esegui(t, fmt.Sprintf(`{"url":%q,"emit_responses":true}`, srv.URL), nil)

	b, _ := json.Marshal(out.Data["responses"])
	var l []map[string]any
	if err := json.Unmarshal(b, &l); err != nil {
		t.Fatalf("responses non serializzabile: %v", err)
	}
	if len(l) != 1 {
		t.Fatalf("attesa 1 risposta, avute %d", len(l))
	}
	r := l[0]
	if r["status"].(float64) != 200 {
		t.Fatalf("status = %v", r["status"])
	}
	if r["content_type"] != "text/html" {
		t.Fatalf("content_type = %v", r["content_type"])
	}
	if r["body"] != "<html><body>ciao</body></html>" {
		t.Fatalf("body = %q", r["body"])
	}
	h, ok := r["headers"].(map[string]any)
	if !ok || h["Server"] == nil {
		t.Fatalf("headers assenti o senza Server: %v", r["headers"])
	}
}
