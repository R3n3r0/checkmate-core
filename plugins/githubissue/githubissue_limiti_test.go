package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestTettoEDryRun(t *testing.T) {
	t.Setenv("GITHUB_ISSUE_TOKEN", tokenProva)
	g, srv := nuovoGitHub(t)
	var molti []any
	for i := 0; i < 4; i++ {
		molti = append(molti, f(fmt.Sprintf("h%d", i), "high"))
	}
	cfg := cfgBase(srv.URL)
	cfg["max_issues"] = 1
	cfg["dry_run"] = true
	out, err := run(t, cfg, molti)
	if err != nil || azioni(esiti(t, out)) != "would_create,skipped,skipped,skipped" || g.scritture != 0 {
		t.Fatalf("%v %v", azioni(esiti(t, out)), err)
	}
	// Raggiunto il tetto non si cerca nemmeno.
	if g.ricerche != 1 {
		t.Fatalf("ricerche: %d", g.ricerche)
	}
	cfg["dry_run"] = false
	cfg["max_findings"] = 2
	cfg["max_issues"] = 5
	out, _ = run(t, cfg, molti)
	if azioni(esiti(t, out)) != "created,created,skipped,skipped" {
		t.Fatalf("max_findings: %v", azioni(esiti(t, out)))
	}
}

func TestEtichetteScartate(t *testing.T) {
	t.Setenv("GITHUB_ISSUE_TOKEN", tokenProva)
	g, srv := nuovoGitHub(t)
	g.rispondi = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPost && r.URL.Path == "/repos/acme/infra/issues" {
			// Come GitHub con un token senza push: issue creato, etichette perse.
			g.issues = append(g.issues, &issueFinto{Number: len(g.issues) + 1, State: "open"})
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(g.issues[len(g.issues)-1].json())
			return true
		}
		return false
	}
	out, err := run(t, cfgBase(srv.URL), []any{f("a", "high"), f("b", "high"), f("c", "high")})
	es := esiti(t, out)
	if err != nil || azioni(es) != "created,skipped,skipped" || es[0].Reason == "" || len(g.issues) != 1 {
		t.Fatalf("%+v %v", es, err)
	}
}

func TestErroriSenzaToken(t *testing.T) {
	t.Setenv("GITHUB_ISSUE_TOKEN", "ghp_sbagliato_ma_segreto")
	_, srv := nuovoGitHub(t)
	_, err := run(t, cfgBase(srv.URL), []any{f("h", "high")})
	if err == nil || strings.Contains(err.Error(), "ghp_sbagliato_ma_segreto") {
		t.Fatalf("%v", err)
	}
	t.Setenv("GITHUB_ISSUE_TOKEN", tokenProva)
	g, srv := nuovoGitHub(t)
	g.rispondi = func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.WriteHeader(http.StatusForbidden)
		return true
	}
	if _, err := run(t, cfgBase(srv.URL), []any{f("h", "high")}); err == nil || !strings.Contains(err.Error(), "limite") {
		t.Fatalf("rate limit: %v", err)
	}
	cfg := cfgBase(srv.URL)
	cfg["repo"] = "altro"
	g.rispondi = nil
	if _, err := run(t, cfg, []any{f("h", "high")}); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("404: %v", err)
	}
}

func TestConfigNonValide(t *testing.T) {
	t.Setenv("GITHUB_ISSUE_TOKEN", tokenProva)
	casi := []map[string]any{
		{"owner": "acme", "repo": "infra"},
		{"owner": "acme", "repo": "../etc", "token_env": "GITHUB_ISSUE_TOKEN"},
		{"owner": "a c", "repo": "infra", "token_env": "GITHUB_ISSUE_TOKEN"},
		{"base_url": "http://ghe.local/api/v3", "owner": "acme", "repo": "infra", "token_env": "GITHUB_ISSUE_TOKEN"},
		{"owner": "acme", "repo": "infra", "token_env": "ghp_incollato-qui"},
		{"owner": "acme", "repo": "infra", "token_env": "GITHUB_ISSUE_TOKEN", "dedupe": "title"},
		{"owner": "acme", "repo": "infra", "token_env": "GITHUB_ISSUE_TOKEN", "labels": []string{"checkmate-x"}},
		{"owner": "acme", "repo": "infra", "token_env": "GITHUB_ISSUE_TOKEN", "on_closed": "delete"},
		{"owner": "acme", "repo": "infra", "token_env": "GITHUB_ISSUE_TOKEN", "max_findings": 100000},
		{"owner": "acme", "repo": "infra", "token_env": "GITHUB_ISSUE_TOKEN", "x": 1},
	}
	for _, c := range casi {
		if _, err := run(t, c, []any{f("h", "high")}); err == nil {
			t.Errorf("%v: doveva fallire", c)
		}
	}
	// Default: api.github.com, ammesso dalla lista.
	t.Setenv(EnvHostAmmessi, "api.github.com")
	imp, err := leggiConfig(json.RawMessage(`{"owner":"acme","repo":"infra","token_env":"GITHUB_ISSUE_TOKEN"}`))
	if err != nil || imp.base != "https://api.github.com" {
		t.Fatalf("%+v %v", imp.base, err)
	}
	if _, err := leggiConfig(json.RawMessage(`{"base_url":"https://ghe.example.com/api/v3","owner":"acme","repo":"infra","token_env":"GITHUB_ISSUE_TOKEN"}`)); err == nil {
		t.Fatal("host fuori lista accettato")
	}
}
