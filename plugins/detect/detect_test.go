package main

import (
	"context"
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// risposta costruisce un elemento della porta responses nella forma che
// arriva dopo il round-trip JSON (status float64, header lista di stringhe).
func risposta(url string, status int, header map[string][]string, body string) map[string]any {
	h := map[string]any{}
	for k, vs := range header {
		var l []any
		for _, v := range vs {
			l = append(l, v)
		}
		h[k] = l
	}
	return map[string]any{"url": url, "status": float64(status), "headers": h, "body": body}
}

func esegui(t *testing.T, cfg string, responses []any) plugincontract.Output {
	t.Helper()
	out, err := detect{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(cfg),
		Data:   map[string]any{"responses": responses},
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return out
}

func findingPer(out plugincontract.Output, key string) map[string]any {
	fs, _ := out.Data["findings"].([]any)
	for _, f := range fs {
		m := f.(map[string]any)
		if m["key"] == key {
			return m
		}
	}
	return nil
}

func TestDetectGitHead(t *testing.T) {
	resp := []any{
		risposta("https://ex.test/.git/HEAD", 200, nil, "ref: refs/heads/main\n"),
		risposta("https://ex.test/", 200, map[string][]string{"Content-Type": {"text/html"}}, "<html>ok</html>"),
	}
	out := esegui(t, `{}`, resp)
	f := findingPer(out, "exposed-git-head")
	if f == nil {
		t.Fatalf("exposed-git-head assente: %v", out.Data["findings"])
	}
	if f["asset"] != "https://ex.test/.git/HEAD" {
		t.Fatalf("asset = %v", f["asset"])
	}
	if f["severity"] != "high" {
		t.Fatalf("severity = %v", f["severity"])
	}
}

func TestDetectServerVersione(t *testing.T) {
	resp := []any{risposta("https://ex.test/", 200, map[string][]string{"Server": {"nginx/1.25.3"}}, "x")}
	out := esegui(t, `{}`, resp)
	f := findingPer(out, "server-version-header")
	if f == nil {
		t.Fatal("server-version-header assente")
	}
	ev, _ := f["evidence"].(map[string]any)
	if ev["version"] != "1.25.3" {
		t.Fatalf("versione nell'evidence = %v", ev["version"])
	}
	if ev["ruleset"] == nil {
		t.Fatal("ruleset assente nell'evidence")
	}
}

func TestDetectFiltroGravita(t *testing.T) {
	// Il server header e' info: con min_severity medium deve sparire.
	resp := []any{risposta("https://ex.test/", 200, map[string][]string{"Server": {"nginx/1.25.3"}}, "x")}
	out := esegui(t, `{"min_severity":"medium"}`, resp)
	if findingPer(out, "server-version-header") != nil {
		t.Fatal("un finding info non deve passare il filtro medium")
	}
}

func TestDetectInputVuoto(t *testing.T) {
	out, err := detect{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatalf("input vuoto non deve dare errore: %v", err)
	}
	if fs, _ := out.Data["findings"].([]any); len(fs) != 0 {
		t.Fatalf("nessun finding atteso, avuti %d", len(fs))
	}
}

func TestDetectConfigInvalida(t *testing.T) {
	_, err := detect{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(`{"min_severity":"boh"}`)})
	if err == nil {
		t.Fatal("min_severity non valida deve dare errore")
	}
}

func TestManifestSchemaValido(t *testing.T) {
	if !json.Valid(detect{}.Manifest().ConfigSchema) {
		t.Fatal("ConfigSchema non e' JSON valido")
	}
}
