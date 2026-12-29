package main

import (
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// TestSegretoInProduzione verifica l'ambito secret: lo stesso segreto nel
// bundle pubblico (js-secrets) e nel repository (repo-scan) diventa una issue
// critical; un'impronta della riga redatta di iac-scan non conta.
func TestSegretoInProduzione(t *testing.T) {
	fs := []plugincontract.Finding{
		{Asset: "https://shop.example.com", Kind: "js-secret", Key: "github-pat/3f2a9c0d1e4b", Severity: "high", Title: "js",
			Evidence: map[string]any{"hash": "3f2a9c0d1e4b", "masked": "ghp_****(40)"}},
		{Asset: "https://github.com/example/shop", Kind: "code-secret", Key: "github-pat/.env/3f2a9c0d1e4b", Severity: "medium", Title: "repo",
			Evidence: map[string]any{"hash": "3f2a9c0d1e4b", "masked": "ghp_****(40)"}},
		// Stessa impronta ma calcolata sulla riga redatta: esclusa.
		{Asset: "https://github.com/example/infra", Kind: "code-secret", Key: "github-pat/x/9b8c7d6e5f4a", Severity: "high", Title: "iac",
			Evidence: map[string]any{"hash": "9b8c7d6e5f4a", "hash_basis": "redacted-match"}},
		{Asset: "https://shop.example.com", Kind: "js-secret", Key: "github-pat/9b8c7d6e5f4a", Severity: "high", Title: "js2",
			Evidence: map[string]any{"hash": "9b8c7d6e5f4a"}},
	}
	got := perKey(esegui(t, `{}`, fs))
	x, ok := got["secret-in-production/secret/3f2a9c0d1e4b"]
	if !ok || x["severity"] != "critical" || x["asset"] != "secret/3f2a9c0d1e4b" {
		t.Fatalf("issue attesa: %v (chiavi %v)", x, chiavi(got))
	}
	if _, ok := got["secret-in-production/secret/9b8c7d6e5f4a"]; ok {
		t.Fatalf("l'impronta della riga redatta non deve correlare")
	}
}
