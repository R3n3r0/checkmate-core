package main

import (
	"encoding/json"
	"go-va-continous-scanner/plugincontract"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --- rapporto ---

func TestModelloPath(t *testing.T) {
	casi := map[string]string{
		"https://x.example":                   "/",
		"https://x.example/":                  "/",
		"https://x.example/item/17?token=abc": "/item/{n}",
		"https://x.example/u/123e4567-e89b-12d3-a456-426614174000/profilo":    "/u/{uuid}/profilo",
		"https://x.example/static/0f1e2d3c4b5a69788796a5b4c3d2e1f0/jquery.js": "/static/{hex}/jquery.js",
		"https://x.example/reset/eyJhbGciOiJIUzI1NiJ9abc123def456":            "/reset/{token}",
		"https://x.example/news/2026-11-27/":                                  "/news/{date}",
		"https://x.example/a/b/c/d/e/f/g/h/i/j":                               "/a/b/c/d/e/f/g/h/*",
		"https://x.example/Chi-Siamo":                                         "/Chi-Siamo",
	}
	for in, atteso := range casi {
		if got := ModelloPath(in); got != atteso {
			t.Errorf("%s: %q, atteso %q", in, got, atteso)
		}
	}
}

func rapportoProva(t *testing.T, sito string) *rapportoZAP {
	t.Helper()
	dir := t.TempDir()
	scriviRapporto(t, dir, sito)
	r, err := leggiRapporto(dir)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func scriviRapporto(t *testing.T, dir, sito string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/rapporto.json")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(sito)
	s := strings.ReplaceAll(string(b), "{{SITO}}", strings.TrimSuffix(sito, "/"))
	s = strings.ReplaceAll(s, "{{PORTA}}", u.Port())
	f := filepath.Join(dir, "zap-report.json")
	if err := os.WriteFile(f, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestAvvisi(t *testing.T) {
	b, _ := Bersaglio("http://127.0.0.1:8080/")
	r := rapportoProva(t, "http://127.0.0.1:8080")
	cfg, _ := leggiConfig(nil)
	imp, _ := Valida(cfg)
	e := Avvisi(r, b, imp)
	chiavi := map[string]plugincontract.Finding{}
	for _, f := range e.Finding {
		chiavi[f.Key] = f
		if f.Kind != kind || f.Asset != "http://127.0.0.1:8080" {
			t.Errorf("finding inatteso: %+v", f)
		}
	}
	for _, k := range []string{"10038-1/", "10038-1/item/{n}", "10010/login", "10003/static/{hex}/jquery.js"} {
		if _, ok := chiavi[k]; !ok {
			t.Errorf("manca %s; avuti %v", k, e.Righe)
		}
	}
	if len(chiavi) != 4 {
		t.Errorf("finding %d, attesi 4 (info sotto soglia, falso positivo e altro sito esclusi)", len(chiavi))
	}
	if f := chiavi["10003/static/{hex}/jquery.js"]; f.Severity != plugincontract.SeverityHigh {
		t.Errorf("gravita' di 10003: %s", f.Severity)
	}
	csp := chiavi["10038-1/item/{n}"]
	if csp.Evidence["count"] != 2 || csp.Evidence["cwe"] != "CWE-693" || !strings.Contains(csp.Detail, "& more") {
		t.Errorf("CSP: %+v", csp)
	}
	tutto, _ := json.Marshal(e)
	if strings.Contains(string(tutto), "SEGRETO-IN-QUERY") || strings.Contains(string(tutto), "abcdef0123456789") {
		t.Error("query o evidenza nel risultato senza include_evidence")
	}
	if len(e.AltriSiti) != 1 || e.Scartati != 2 {
		t.Errorf("altri siti %v, scartati %d", e.AltriSiti, e.Scartati)
	}

	// group_by alert, info compresi, con l'evidenza.
	cfg, _ = leggiConfig(json.RawMessage(`{"group_by":"alert","min_risk":"info","include_evidence":true}`))
	imp, _ = Valida(cfg)
	e = Avvisi(r, b, imp)
	chiavi = map[string]plugincontract.Finding{}
	for _, f := range e.Finding {
		chiavi[f.Key] = f
	}
	csp, ok := chiavi["10038-1/*"]
	if !ok || len(csp.Evidence["paths"].([]string)) != 2 {
		t.Errorf("group_by alert: %v", chiavi)
	}
	if _, ok := chiavi["10027/*"]; !ok {
		t.Error("info con min_risk info atteso")
	}
	tutto, _ = json.Marshal(e)
	if !strings.Contains(string(tutto), "hunter2") {
		t.Error("include_evidence senza evidenza")
	}
}

func TestRiduciSpec(t *testing.T) {
	yamlSpec := `openapi: 3.0.3
info: {title: t, version: "1"}
paths:
  /users:
    get:
      responses:
        200: {description: ok}
    post:
      responses:
        201: {description: creato}
  /users/{id}:
    parameters: [{name: id, in: path, required: true}]
    delete: {responses: {204: {description: x}}}
    head: {responses: {200: {description: x}}}
  /esterno:
    $ref: 'https://evil.example/paths.yaml'
`
	out, op, scartate, err := RiduciSpec([]byte(yamlSpec))
	if err != nil {
		t.Fatal(err)
	}
	if op != 2 || scartate != 2 {
		t.Errorf("operazioni %d, scartate %d", op, scartate)
	}
	s := string(out)
	if strings.Contains(s, `"post"`) || strings.Contains(s, `"delete"`) || strings.Contains(s, "evil.example") {
		t.Errorf("spec ridotta con operazioni o riferimenti non ammessi: %s", s)
	}
	if !strings.Contains(s, `"200"`) || !strings.Contains(s, `"head"`) {
		t.Errorf("spec ridotta: %s", s)
	}
	for _, cattiva := range []string{`{"paths":{}}`, `[1,2]`, `openapi: 3.0.0`, "\x00\x01"} {
		if _, _, _, err := RiduciSpec([]byte(cattiva)); err == nil {
			t.Errorf("%q accettata", cattiva)
		}
	}
}
