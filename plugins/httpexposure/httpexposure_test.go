package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestManifest(t *testing.T) {
	m := httpexposure{}.Manifest()
	if m.Name != "http-exposure" || m.APIVersion != plugincontract.APIVersion {
		t.Fatalf("manifest: %+v", m)
	}
	var schema map[string]any
	if err := json.Unmarshal(m.ConfigSchema, &schema); err != nil {
		t.Fatalf("schema non valido: %v", err)
	}
	trovata := false
	for _, p := range m.Outputs {
		if p.Name == plugincontract.FindingsPort && p.Type == plugincontract.TypeFindings {
			trovata = true
		}
	}
	if !trovata || m.UI.Type != "table" {
		t.Fatal("manca la porta findings o la UI table")
	}
}

func TestTuttoEsposto(t *testing.T) {
	s := &sito{risorse: esposto()}
	srv := avvia(t, s)
	out := esegui(t, map[string]any{"url": srv.URL + "/?token=SEGRETO"}, nil)
	fs := perChiave(t, out)
	attese := map[string]string{
		"/.git/HEAD": "high", "/.git/config": "high", "/.env": "high", "/.DS_Store": "low",
		"/server-status": "medium", "/server-info": "medium", "/phpinfo.php": "medium",
		"/actuator": "low", "/actuator/env": "high", "/actuator/heapdump": "high",
		"/.svn/entries": "high", "/backup.zip": "high", "/dump.sql": "high",
		"/wp-config.php.bak": "high", "/config.json": "medium",
		"/swagger.json": "low", "/openapi.json": "low", "/api-docs": "low",
		"/debug/pprof/": "medium", "/metrics": "low",
		"/.well-known/security.txt": "info", "/robots.txt": "info",
	}
	for k, sev := range attese {
		f := fs[k]
		if f == nil {
			t.Errorf("manca il finding %s", k)
			continue
		}
		if f["severity"] != sev {
			t.Errorf("%s: gravita' %v, attesa %s", k, f["severity"], sev)
		}
		if f["asset"] != srv.URL {
			t.Errorf("%s: asset %v", k, f["asset"])
		}
	}
	// I dump non dichiarati non ci sono.
	for _, k := range []string{"/backup.sql", "/database.sql", "/db.sql"} {
		if fs[k] != nil {
			t.Errorf("%s non doveva esserci: %v", k, fs[k])
		}
	}
	if len(fs) != len(attese) {
		t.Errorf("finding: %d, attesi %d", len(fs), len(attese))
	}

	// Nessun segreto nell'output, in nessuna porta.
	b, _ := json.Marshal(out)
	for _, segreto := range []string{"SEGRETISSIMO", "hunter2", "TOKENSEGRETO", "SEGRETO", "abc\""} {
		if strings.Contains(string(b), segreto) {
			t.Errorf("l'output contiene %q", segreto)
		}
	}
	env := fs["/.env"]["evidence"].(map[string]any)
	chiavi := env["keys"].([]any)
	if len(chiavi) != 3 || chiavi[0] != "APP_KEY" || chiavi[2] != "AWS_SECRET_ACCESS_KEY" {
		t.Errorf("chiavi .env = %v", chiavi)
	}
	if ev := fs["/.git/HEAD"]["evidence"].(map[string]any); ev["ref"] != "refs/heads/main" {
		t.Errorf("evidence .git/HEAD = %v", ev)
	}
	if ev := fs["/phpinfo.php"]["evidence"].(map[string]any); ev["php_version"] != "8.2.7" {
		t.Errorf("evidence phpinfo = %v", ev)
	}
	if ev := fs["/robots.txt"]["evidence"].(map[string]any); len(ev["disallow"].([]any)) != 2 {
		t.Errorf("evidence robots = %v", ev)
	}
	if ev := fs["/config.json"]["evidence"].(map[string]any); ev["sensitive_keys"] == nil {
		t.Errorf("evidence config.json = %v", ev)
	}

	// I file pesanti si verificano solo con HEAD.
	for _, p := range []string{"/actuator/heapdump", "/backup.zip", "/dump.sql", "/backup.sql"} {
		for _, m := range s.metodiPer(p) {
			if m != http.MethodHead {
				t.Errorf("%s richiesto con %s", p, m)
			}
		}
	}
	var r struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(out.Render, &r); err != nil || len(r.Rows) != len(Catalogo) {
		t.Fatalf("render = %s", out.Render)
	}
}
