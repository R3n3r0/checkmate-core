package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// rispostePerDetect ri-serializza la porta responses nella forma che arriva a
// un nodo a valle (status float64, headers oggetto), come la consuma detect.
func rispostePerDetect(t *testing.T, out map[string]any) []map[string]any {
	t.Helper()
	b, _ := json.Marshal(out["responses"])
	var l []map[string]any
	if err := json.Unmarshal(b, &l); err != nil {
		t.Fatalf("responses non serializzabile: %v", err)
	}
	return l
}

func TestRisposteSpenteDiDefault(t *testing.T) {
	srv := sitoWordPress(t)
	out := esegui(t, fmt.Sprintf(`{"url":%q,"eol_offline":true,"favicon":false}`, srv.URL), nil)
	if _, c := out.Data["responses"]; c {
		t.Fatal("senza emit_responses la porta responses non deve esistere")
	}
}

func TestRisposteAccese(t *testing.T) {
	srv := sitoWordPress(t)
	out := esegui(t, fmt.Sprintf(`{"url":%q,"emit_responses":true,"eol_offline":true,"favicon":false}`, srv.URL), nil)
	risposte := rispostePerDetect(t, out.Data)
	if len(risposte) != 1 {
		t.Fatalf("attesa 1 risposta (la pagina base), avute %d", len(risposte))
	}
	r := risposte[0]
	if r["status"].(float64) != 200 {
		t.Fatalf("status = %v", r["status"])
	}
	if r["content_type"] != "text/html" {
		t.Fatalf("content_type = %v", r["content_type"])
	}
	if body, _ := r["body"].(string); !strings.Contains(body, "WordPress 5.8.1") {
		t.Fatalf("il corpo non contiene l'HTML della pagina: %q", body)
	}
	// Gli header servono alle regole di detect (es. versione del server).
	h, ok := r["headers"].(map[string]any)
	if !ok || h["Server"] == nil {
		t.Fatalf("headers assenti o senza Server: %v", r["headers"])
	}
}
