package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// sito e' un server finto: le risorse indicate, e per tutto il resto il
// fallback (un 404 per default).
type sito struct {
	risorse  map[string]risorsa
	fallback func(w http.ResponseWriter, r *http.Request)
	// prima di servire, un filtro puo' rispondere al posto del sito (WAF).
	filtro    func(w http.ResponseWriter, r *http.Request, n int64) bool
	richieste atomic.Int64
}

type risorsa struct {
	status   int
	corpo    string
	location string
}

func (s *sito) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n := s.richieste.Add(1)
	if s.filtro != nil && s.filtro(w, r, n) {
		return
	}
	ris, ok := s.risorse[r.URL.Path]
	if !ok {
		if s.fallback != nil {
			s.fallback(w, r)
			return
		}
		http.NotFound(w, r)
		return
	}
	if ris.location != "" {
		w.Header().Set("Location", ris.location)
	}
	if ris.status == 0 {
		ris.status = 200
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(ris.status)
	_, _ = w.Write([]byte(ris.corpo))
}

func avvia(t *testing.T, s *sito) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return srv
}

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) plugincontract.Output {
	t.Helper()
	if _, ok := cfg["rate_limit"]; !ok {
		cfg["rate_limit"] = 100
	}
	raw, _ := json.Marshal(cfg)
	out, err := contentdiscovery{}.Execute(context.Background(), plugincontract.Input{Config: raw, Data: dati})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	b, _ := json.Marshal(out)
	var back plugincontract.Output
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	return back
}

func risultato(out plugincontract.Output) map[string]any {
	r, _ := out.Data["result"].(map[string]any)
	return r
}

func perChiave(t *testing.T, out plugincontract.Output) map[string]map[string]any {
	t.Helper()
	lista, ok := out.Data[plugincontract.FindingsPort].([]any)
	if !ok {
		t.Fatalf("manca l'uscita findings: %v", risultato(out))
	}
	m := map[string]map[string]any{}
	for _, v := range lista {
		f := v.(map[string]any)
		if f["kind"] != kindScoperta {
			t.Errorf("kind = %v", f["kind"])
		}
		m[f["key"].(string)] = f
	}
	return m
}

func chiavi(m map[string]map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// nascosto e' un sito con qualcosa di nascosto in ogni categoria.
func nascosto() *sito {
	return &sito{risorse: map[string]risorsa{
		"/admin":      {status: 301, location: "/admin/"},
		"/admin/":     {corpo: "<html><title>Pannello di amministrazione</title><form>login</form></html>"},
		"/.env":       {corpo: "APP_KEY=segreto\nDB_PASSWORD=hunter2\n"},
		"/backup.zip": {corpo: "PK\x03\x04 archivio"},
		"/.git/":      {status: 403, corpo: "Forbidden"},
		"/api/":       {status: 401, corpo: `{"error":"unauthorized"}`},
		"/uploads/":   {corpo: "<html><title>Index of /uploads</title><a href=\"a.pdf\">a.pdf</a></html>"},
		"/about":      {corpo: "<html>chi sono</html>"},
		"/dashboard":  {status: 302, location: "/login?next=/dashboard"},
		"/debug/":     {status: 500, corpo: "panic: runtime error"},
		"/robots.txt": {corpo: "User-agent: *\nAllow: /\n"},
	}}
}
