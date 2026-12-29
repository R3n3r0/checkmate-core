package main

import (
	"encoding/json"
	"go-va-continous-scanner/plugincontract"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Un sito che risponde 200 con la stessa pagina a ogni percorso non deve
// produrre nessun finding di esposizione.
func TestSoft404(t *testing.T) {
	s := &sito{fallback: func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<!doctype html><html><body>Pagina non trovata</body></html>"))
	}}
	srv := avvia(t, s)
	fs := perChiave(t, esegui(t, map[string]any{"url": srv.URL}, nil))
	if len(fs) != 1 || fs["/.well-known/security.txt"] == nil || fs["/.well-known/security.txt"]["title"] != "security.txt assente" {
		t.Fatalf("con un soft-404 attesa solo l'assenza di security.txt, ottenuti %v", fs)
	}
}

// Un catch-all che risponde a tutto con un file binario: la HEAD del percorso
// inesistente da' lo stesso esito, e il backup non va segnalato.
func TestCatchAllBinario(t *testing.T) {
	s := &sito{fallback: func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte("xxxx"))
	}}
	srv := avvia(t, s)
	out := esegui(t, map[string]any{"url": srv.URL, "checks": []string{"/backup.zip", "/actuator/heapdump"}}, nil)
	if fs := perChiave(t, out); len(fs) != 0 {
		t.Fatalf("finding inattesi: %v", fs)
	}
	var r struct {
		Rows []map[string]any `json:"rows"`
	}
	_ = json.Unmarshal(out.Render, &r)
	for _, riga := range r.Rows {
		if riga["outcome"] != "inconclusive" {
			t.Errorf("riga %v: atteso inconclusive", riga)
		}
	}
}

func TestNienteEspostoListaVuota(t *testing.T) {
	srv := avvia(t, &sito{})
	out := esegui(t, map[string]any{"url": srv.URL, "checks": []string{"/.git/HEAD", ".env"}}, nil)
	fs := perChiave(t, out)
	if len(fs) != 0 {
		t.Fatalf("finding inattesi: %v", fs)
	}
	res := out.Data["result"].(map[string]any)
	if res["exposed"] != float64(0) || len(res["checks"].([]any)) != 2 {
		t.Errorf("result = %v", res)
	}
}

func TestBasePath(t *testing.T) {
	r := esposto()
	s := &sito{risorse: map[string]risorsa{
		"/app/.git/HEAD":            r["/.git/HEAD"],
		"/.well-known/security.txt": r["/.well-known/security.txt"],
	}}
	srv := avvia(t, s)
	fs := perChiave(t, esegui(t, map[string]any{"url": srv.URL + "/app/", "checks": []string{"/.git/HEAD", "/.well-known/security.txt"}}, nil))
	if f := fs["/.git/HEAD"]; f == nil || f["asset"] != srv.URL+"/app" {
		t.Fatalf(".git/HEAD sotto /app = %v", f)
	}
	if f := fs["/.well-known/security.txt"]; f == nil || f["title"] != "security.txt presente" {
		t.Fatalf("security.txt va cercato alla radice: %v", f)
	}
}

func TestSecurityTxtScaduto(t *testing.T) {
	s := &sito{risorse: map[string]risorsa{"/.well-known/security.txt": {corpo: "Contact: https://x\nExpires: 2020-01-01T00:00:00Z\n", tipo: "text/plain"}}}
	srv := avvia(t, s)
	fs := perChiave(t, esegui(t, map[string]any{"url": srv.URL, "checks": []string{"/.well-known/security.txt"}}, nil))
	if f := fs["/.well-known/security.txt"]; f == nil || f["severity"] != "low" {
		t.Fatalf("security.txt scaduto = %v", f)
	}
}

// Irraggiungibile: nessuna uscita findings, e l'errore non cita la URL.
func TestIrraggiungibile(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	u := srv.URL
	srv.Close()
	out := esegui(t, map[string]any{"url": strings.Replace(u, "http://", "http://utente:pw@", 1) + "/segreto?token=X", "timeout_ms": 5000}, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("con il sito irraggiungibile l'uscita findings non deve esserci")
	}
	res := out.Data["result"].(map[string]any)
	e, _ := res["error"].(string)
	if e == "" || strings.Contains(e, "pw") || strings.Contains(e, "token") || strings.Contains(e, "segreto") {
		t.Fatalf("errore = %q", e)
	}
}

// Un controllo senza risposta (qui un 429) rende il run incompleto.
func TestControlloFallitoNienteFindings(t *testing.T) {
	s := &sito{risorse: map[string]risorsa{
		"/.git/HEAD": {corpo: "ref: refs/heads/main\n"},
		"/.env":      {status: http.StatusTooManyRequests},
	}}
	srv := avvia(t, s)
	out := esegui(t, map[string]any{"url": srv.URL, "checks": []string{"/.git/HEAD", "/.env"}}, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("con un controllo fallito l'uscita findings non deve esserci")
	}
	res := out.Data["result"].(map[string]any)
	if len(res["errors"].([]any)) != 1 {
		t.Fatalf("result = %v", res)
	}
}

func TestRedirectNonSeguito(t *testing.T) {
	s := &sito{fallback: func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login", http.StatusFound)
	}, risorse: map[string]risorsa{"/login": {corpo: "ref: refs/heads/main\n"}}}
	srv := avvia(t, s)
	fs := perChiave(t, esegui(t, map[string]any{"url": srv.URL, "checks": []string{"/.git/HEAD"}}, nil))
	if len(fs) != 0 {
		t.Fatalf("un redirect non e' la risorsa: %v", fs)
	}
}
