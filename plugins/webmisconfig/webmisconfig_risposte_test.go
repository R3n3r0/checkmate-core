package main

import (
	"net/http"
	"testing"
)

// sitoHTML risponde a qualunque percorso con HTML e un header Server.
func sitoHTML() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Server", "nginx/1.25.3")
		_, _ = w.Write([]byte("<html><body>ciao</body></html>"))
	})
}

func TestRisposteSpenteDiDefault(t *testing.T) {
	srv := avvia(t, sitoHTML())
	out := esegui(t, map[string]any{"url": srv.URL, "checks": []string{"directory-listing"}}, nil)
	if _, c := out.Data["responses"]; c {
		t.Fatal("senza emit_responses la porta responses non deve esistere")
	}
}

func TestRisposteAccese(t *testing.T) {
	srv := avvia(t, sitoHTML())
	out := esegui(t, map[string]any{"url": srv.URL, "emit_responses": true, "checks": []string{"directory-listing"}}, nil)
	risposte, _ := out.Data["responses"].([]any)
	if len(risposte) == 0 {
		t.Fatal("con emit_responses attesa almeno una risposta GET")
	}
	// Forma che detect consuma: status float64, headers oggetto, body stringa.
	visti := map[string]bool{}
	for _, v := range risposte {
		m := v.(map[string]any)
		u := m["url"].(string)
		if visti[u] {
			t.Fatalf("URL duplicata nella porta responses: %s", u)
		}
		visti[u] = true
		if m["status"].(float64) != 200 {
			t.Fatalf("status = %v", m["status"])
		}
		if body, _ := m["body"].(string); body == "" {
			t.Fatal("corpo vuoto in una risposta GET")
		}
		if _, ok := m["headers"].(map[string]any); !ok {
			t.Fatalf("headers non e' un oggetto: %T", m["headers"])
		}
	}
}
