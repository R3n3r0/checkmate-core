package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// sito e' un server finto: risponde con le risorse indicate e, per tutto il
// resto, con il fallback (404 o un soft-404).
type sito struct {
	risorse  map[string]risorsa
	fallback func(w http.ResponseWriter, r *http.Request)
	mu       sync.Mutex
	metodi   map[string][]string
}

type risorsa struct {
	status int
	tipo   string
	corpo  string
	// lunghezza dichiarata per HEAD (0 = calcolata dal corpo)
	lunghezza string
}

func (s *sito) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.metodi == nil {
		s.metodi = map[string][]string{}
	}
	s.metodi[r.URL.Path] = append(s.metodi[r.URL.Path], r.Method)
	s.mu.Unlock()
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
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
	if ris.tipo != "" {
		w.Header().Set("Content-Type", ris.tipo)
	}
	if ris.lunghezza != "" {
		w.Header().Set("Content-Length", ris.lunghezza)
	}
	if ris.status == 0 {
		ris.status = 200
	}
	w.WriteHeader(ris.status)
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte(ris.corpo))
	}
}

func (s *sito) metodiPer(p string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.metodi[p]...)
}

func avvia(t *testing.T, s *sito) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return srv
}

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) plugincontract.Output {
	t.Helper()
	out, err := prova(cfg, dati)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return viaWire(t, out)
}

func prova(cfg map[string]any, dati map[string]any) (plugincontract.Output, error) {
	var raw json.RawMessage
	if cfg != nil {
		raw, _ = json.Marshal(cfg)
	}
	return httpexposure{}.Execute(context.Background(), plugincontract.Input{Config: raw, Data: dati})
}

func viaWire(t *testing.T, out plugincontract.Output) plugincontract.Output {
	t.Helper()
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("output non serializzabile: %v", err)
	}
	var back plugincontract.Output
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	return back
}

func perChiave(t *testing.T, out plugincontract.Output) map[string]map[string]any {
	t.Helper()
	lista, ok := out.Data[plugincontract.FindingsPort].([]any)
	if !ok {
		t.Fatalf("manca l'uscita findings: %v", out.Data["result"])
	}
	m := map[string]map[string]any{}
	for _, v := range lista {
		f := v.(map[string]any)
		if f["kind"] != kindEsposizione {
			t.Errorf("kind = %v", f["kind"])
		}
		m[f["key"].(string)] = f
	}
	return m
}

// esposto e' un sito con tutte le risorse della lista esposte.
func esposto() map[string]risorsa {
	return map[string]risorsa{
		"/.git/HEAD":                {corpo: "ref: refs/heads/main\n", tipo: "text/plain"},
		"/.git/config":              {corpo: "[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = https://utente:TOKENSEGRETO@git.example.com/r.git\n", tipo: "text/plain"},
		"/.env":                     {corpo: "# configurazione\nAPP_KEY=base64:SEGRETISSIMO\nDB_PASSWORD=\"hunter2\"\nexport AWS_SECRET_ACCESS_KEY=abc\n\n", tipo: "text/plain"},
		"/.DS_Store":                {corpo: "\x00\x00\x00\x01Bud1\x00\x00\x10\x00", tipo: "application/octet-stream"},
		"/server-status":            {corpo: "<html><title>Apache Status</title><h1>Apache Server Status for x</h1>Server uptime: 1 day Scoreboard", tipo: "text/html"},
		"/server-info":              {corpo: "<html><h1>Apache Server Information</h1></html>", tipo: "text/html"},
		"/phpinfo.php":              {corpo: "<html><head><title>PHP 8.2.7 - phpinfo()</title></head><h1 class=\"p\">PHP Version 8.2.7</h1></html>", tipo: "text/html"},
		"/actuator":                 {corpo: `{"_links":{"self":{"href":"/actuator"},"env":{"href":"/actuator/env"},"health":{"href":"/actuator/health"}}}`, tipo: "application/vnd.spring-boot.actuator.v3+json"},
		"/actuator/env":             {corpo: `{"activeProfiles":["prod"],"propertySources":[{"name":"systemEnvironment","properties":{"DB_PASSWORD":{"value":"******"}}}]}`, tipo: "application/json"},
		"/actuator/heapdump":        {corpo: "JAVA PROFILE 1.0.2", tipo: "application/octet-stream", lunghezza: "18"},
		"/.svn/entries":             {corpo: "12\n", tipo: "text/plain"},
		"/backup.zip":               {corpo: "PK\x03\x04", tipo: "application/zip"},
		"/dump.sql":                 {corpo: "CREATE TABLE x;", tipo: "application/sql"},
		"/wp-config.php.bak":        {corpo: "<?php\ndefine( 'DB_NAME', 'wp' );\ndefine( 'DB_USER', 'wp' );\ndefine( 'DB_PASSWORD', 'SEGRETO' );\n", tipo: "application/octet-stream"},
		"/config.json":              {corpo: `{"apiUrl":"https://api","auth":{"clientSecret":"SEGRETO"}}`, tipo: "application/json"},
		"/swagger.json":             {corpo: `{"swagger":"2.0","info":{"title":"x"},"paths":{"/a":{},"/b":{}}}`, tipo: "application/json"},
		"/openapi.json":             {corpo: `{"openapi":"3.0.1","info":{"title":"x"},"paths":{"/a":{}}}`, tipo: "application/json"},
		"/api-docs":                 {corpo: `<!DOCTYPE html><html><head><link rel="stylesheet" href="swagger-ui.css"></head></html>`, tipo: "text/html"},
		"/debug/pprof/":             {corpo: "<html><body>Types of profiles available: <a href=\"goroutine?debug=1\">goroutine</a></body></html>", tipo: "text/html"},
		"/metrics":                  {corpo: "# HELP go_goroutines Number of goroutines.\n# TYPE go_goroutines gauge\ngo_goroutines 12\n", tipo: "text/plain; version=0.0.4"},
		"/.well-known/security.txt": {corpo: "Contact: mailto:security@example.com\nExpires: 2999-01-01T00:00:00Z\n", tipo: "text/plain"},
		"/robots.txt":               {corpo: "User-agent: *\nDisallow: /admin/\nDisallow: /private\nDisallow:\n", tipo: "text/plain"},
	}
}
