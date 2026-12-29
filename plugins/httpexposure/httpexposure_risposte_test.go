package main

import "testing"

// risposteDa estrae la porta responses dall'output (gia' passato via wire).
func risposteDa(out map[string]any) []any {
	l, _ := out["responses"].([]any)
	return l
}

func TestRisposteSpenteDiDefault(t *testing.T) {
	srv := avvia(t, &sito{risorse: esposto()})
	out := esegui(t, map[string]any{"url": srv.URL, "checks": []string{"/.git/HEAD"}}, nil)
	if _, c := out.Data["responses"]; c {
		t.Fatal("senza emit_responses la porta responses non deve esistere")
	}
}

func TestRisposteAccese(t *testing.T) {
	srv := avvia(t, &sito{risorse: esposto()})
	out := esegui(t, map[string]any{"url": srv.URL, "emit_responses": true, "checks": []string{"/.git/HEAD"}}, nil)
	risposte := risposteDa(out.Data)
	if len(risposte) != 1 {
		t.Fatalf("attesa 1 risposta, avute %d", len(risposte))
	}
	m := risposte[0].(map[string]any)
	// La forma e' quella che detect consuma: url, status, content_type, headers,
	// body (dopo il round-trip JSON: status float64, headers oggetto).
	if m["status"].(float64) != 200 {
		t.Fatalf("status = %v", m["status"])
	}
	if m["content_type"] != "text/plain" {
		t.Fatalf("content_type = %v", m["content_type"])
	}
	if m["body"] != "ref: refs/heads/main\n" {
		t.Fatalf("body = %q", m["body"])
	}
	if _, ok := m["headers"].(map[string]any); !ok {
		t.Fatalf("headers non e' un oggetto: %T", m["headers"])
	}
}

func TestRisposteSoloBodyNonTronco(t *testing.T) {
	srv := avvia(t, &sito{risorse: esposto()})
	out := esegui(t, map[string]any{"url": srv.URL, "emit_responses": true, "checks": []string{"/.git/HEAD"}}, nil)
	m := risposteDa(out.Data)[0].(map[string]any)
	// truncated e' omitempty: su un corpo piccolo non deve comparire.
	if _, c := m["truncated"]; c {
		t.Fatalf("truncated non atteso su corpo piccolo: %v", m["truncated"])
	}
}
