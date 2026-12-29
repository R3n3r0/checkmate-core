package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/consegna"
)

func init() {
	consegna.AttesaBase = time.Millisecond
	consegna.AttesaMassima = 5 * time.Millisecond
	consegna.RetryAfterMassimo = 10 * time.Millisecond
}

const tokenProva = "ghp_tokenDiProvaSegreto"

func run(t *testing.T, cfg map[string]any, findings any) (plugincontract.Output, error) {
	t.Helper()
	b, _ := json.Marshal(cfg)
	return githubissue{}.Execute(context.Background(), plugincontract.Input{Config: b, Data: map[string]any{"findings": findings}})
}

func esiti(t *testing.T, out plugincontract.Output) []esitoIssue {
	t.Helper()
	b, _ := json.Marshal(out.Data["issues"])
	var es []esitoIssue
	if err := json.Unmarshal(b, &es); err != nil {
		t.Fatal(err)
	}
	return es
}

func azioni(es []esitoIssue) string {
	var a []string
	for _, e := range es {
		a = append(a, e.Action)
	}
	return strings.Join(a, ",")
}

func f(asset, sev string) map[string]any {
	return map[string]any{
		"asset": asset, "kind": "tls-certificate", "key": "expiry", "severity": sev, "title": "Certificato in scadenza",
		"detail": "Scade fra 5 giorni.", "evidence": map[string]any{"not_after": "2026-12-01"},
		"references": []any{"https://example.com/tls", "javascript:alert(1)"},
	}
}

func cfgBase(url string) map[string]any {
	return map[string]any{"base_url": url, "allow_insecure_http": true, "owner": "acme", "repo": "infra", "token_env": "GITHUB_ISSUE_TOKEN"}
}

func TestManifest(t *testing.T) {
	m := githubissue{}.Manifest()
	if m.APIVersion != plugincontract.APIVersion || m.Name != "github-issue" {
		t.Fatal(m)
	}
	var s map[string]any
	if err := json.Unmarshal(m.ConfigSchema, &s); err != nil {
		t.Fatal(err)
	}
	for _, p := range m.Outputs {
		if p.Name == plugincontract.FindingsPort {
			t.Fatal("un nodo di ticketing non deve emettere findings")
		}
	}
}
