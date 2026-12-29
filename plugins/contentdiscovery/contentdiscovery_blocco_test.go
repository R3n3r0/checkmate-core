package main

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// Dopo qualche richiesta il WAF presenta la challenge: la scansione si ferma
// e i finding non si emettono.
func TestBloccoWAF(t *testing.T) {
	s := nascosto()
	s.filtro = func(w http.ResponseWriter, r *http.Request, n int64) bool {
		// Oltre la calibrazione della radice (una richiesta per estensione).
		if n < 120 {
			return false
		}
		w.Header().Set("Server", "cloudflare")
		w.Header().Set("Cf-Mitigated", "challenge")
		w.WriteHeader(403)
		_, _ = w.Write([]byte("<title>Just a moment...</title>"))
		return true
	}
	srv := avvia(t, s)
	out := esegui(t, map[string]any{"url": srv.URL}, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("bloccato: niente findings")
	}
	r := risultato(out)
	if r["blocked"] != true || !strings.Contains(r["warning"].(string), "WAF") {
		t.Fatalf("risultato: %v", r)
	}
	// Si ferma presto, non prova tutto il dizionario.
	if n := s.richieste.Load(); n > 140 {
		t.Errorf("%d richieste dopo il blocco", n)
	}
}

func TestBloccoAllaCalibrazione(t *testing.T) {
	s := &sito{filtro: func(w http.ResponseWriter, r *http.Request, n int64) bool {
		w.WriteHeader(http.StatusTooManyRequests)
		return true
	}}
	srv := avvia(t, s)
	out := esegui(t, map[string]any{"url": srv.URL, "wordlist": "none", "words": []string{"admin/"}}, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("niente findings")
	}
	if e, _ := risultato(out)["error"].(string); !strings.Contains(e, "blocco") {
		t.Fatalf("errore = %q", e)
	}
}

func TestTettoRichieste(t *testing.T) {
	srv := avvia(t, nascosto())
	out := esegui(t, map[string]any{"url": srv.URL, "max_requests": 50}, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("troncato: niente findings")
	}
	if r := risultato(out); r["truncated"] != true {
		t.Fatalf("risultato: %v", r)
	}
}

// Una regola del WAF su un percorso (Cloudflare blocca wp-config.php.bak)
// non e' un blocco dello scanner: si annota e la scansione va fino in fondo.
func TestRegolaWAFSuUnPercorso(t *testing.T) {
	s := nascosto()
	s.filtro = func(w http.ResponseWriter, r *http.Request, n int64) bool {
		if !strings.HasSuffix(r.URL.Path, ".bak") {
			return false
		}
		w.Header().Set("Server", "cloudflare")
		w.WriteHeader(403)
		_, _ = w.Write([]byte("<title>Attention Required! | Cloudflare</title>"))
		return true
	}
	srv := avvia(t, s)
	out := esegui(t, map[string]any{"url": srv.URL, "concurrency": 8}, nil)
	f := perChiave(t, out)
	if _, ok := f["/.env"]; !ok {
		t.Fatalf("manca /.env: %v", chiavi(f))
	}
	r := risultato(out)
	if r["blocked"] != nil || r["waf_blocked"].(float64) < 5 {
		t.Fatalf("risultato: %v", r)
	}
	// La calibrazione .bak e' bloccata anch'essa: si usa quella senza
	// estensione, e non e' un errore.
	if p := r["waf_blocked_paths"].([]any); !slices.Contains(p, any("/wp-config.php.bak")) {
		t.Errorf("percorsi bloccati: %v", p)
	}
	if e := r["waf_blocked_extensions"].([]any); !slices.Equal(e, []any{".bak"}) {
		t.Errorf("estensioni bloccate: %v", e)
	}
}
