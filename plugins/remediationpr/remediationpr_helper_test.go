package main

import (
	"context"
	"encoding/json"
	"go-va-continous-scanner/plugincontract"
	"testing"
)

func vuln(asset, eco, pkg, ver, id, sev string, fixed ...string) map[string]any {
	fx := []any{}
	for _, f := range fixed {
		fx = append(fx, f)
	}
	return map[string]any{"asset": asset, "kind": "package-vuln", "key": eco + "/" + pkg + "/" + id, "severity": sev, "title": pkg + " " + id,
		"evidence": map[string]any{"ecosystem": eco, "package": pkg, "version": ver, "fixed": fx}}
}

func misconfig(asset, check, file string, inizio, fine int) map[string]any {
	return map[string]any{"asset": asset, "kind": "iac-misconfig", "key": check + "/" + file + "/api", "severity": "high", "title": check,
		"evidence": map[string]any{"check_id": check, "file": file, "start_line": inizio, "end_line": fine}}
}

const assetProva = "https://github.com/acme/shop"

func findingProva() []any {
	return []any{
		vuln(assetProva, "Go", "github.com/gin-gonic/gin", "1.9.0", "GO-2023-1737", "high", "1.9.1"),
		vuln(assetProva, "Go", "github.com/gin-gonic/gin", "1.9.0", "GHSA-2c4m-59x9-fr2g", "medium", "1.9.1", "1.10.0"),
		// Solo con una major: niente PR.
		vuln(assetProva, "Go", "github.com/vecchio/major", "1.4.0", "GO-2024-0001", "high", "2.0.0"),
		vuln(assetProva, "npm", "lodash", "4.17.15", "GHSA-35jh-r3h4-6jhm", "critical", "4.17.21"),
		// Transitiva: non nei manifest.
		vuln(assetProva, "npm", "minimist", "1.2.5", "GHSA-xvch-5gv4-984h", "critical", "1.2.6"),
		vuln(assetProva, "Maven", "com.example:lib", "1.0.0", "GHSA-xxxx-0000-0000", "high", "1.0.1"),
		// Altro repository: ignorato senza asset in config.
		vuln("https://github.com/altro/repo", "npm", "express", "4.17.1", "GHSA-rv95-896h-c2vc", "high", "4.19.2"),
		misconfig(assetProva, "KSV-0017", "k8s/deploy.yaml", 6, 10),
		// Check senza modello.
		misconfig(assetProva, "KSV-0012", "k8s/deploy.yaml", 6, 10),
	}
}

func cfgProva(url, modo string) map[string]any {
	return map[string]any{"mode": modo, "provider": "github", "base_url": url, "allow_insecure_http": true, "repo": "acme/shop",
		"token_env": "REMEDIATION_PR_TOKEN", "manifests": []string{"go.mod", "package.json", "requirements.txt", "pom.xml"}, "labels": []string{"security"}}
}

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) (plugincontract.Output, error) {
	t.Helper()
	b, _ := json.Marshal(cfg)
	return remediationPR{}.Execute(context.Background(), plugincontract.Input{Config: b, Data: dati})
}

func esitiDi(t *testing.T, out plugincontract.Output) []esitoPR {
	t.Helper()
	b, _ := json.Marshal(out.Data["prs"])
	var es []esitoPR
	if err := json.Unmarshal(b, &es); err != nil {
		t.Fatal(err)
	}
	return es
}

func perAzione(es []esitoPR, a string) []esitoPR {
	var out []esitoPR
	for _, e := range es {
		if e.Action == a {
			out = append(out, e)
		}
	}
	return out
}

// pianoComeDalGate simula il passaggio da approval-gate: il valore arriva
// dopo un giro JSON.
func pianoComeDalGate(t *testing.T, out plugincontract.Output) any {
	t.Helper()
	b, err := json.Marshal(out.Data["plan"])
	if err != nil || out.Data["plan"] == nil {
		t.Fatalf("nessun piano: %v", out.Data)
	}
	var v any
	_ = json.Unmarshal(b, &v)
	return v
}

func ambiente(t *testing.T) {
	t.Setenv("REMEDIATION_PR_TOKEN", tokenProva)
	t.Setenv(EnvHostAmmessi, "")
	t.Setenv(EnvRepoAmmessi, "acme/shop")
}
