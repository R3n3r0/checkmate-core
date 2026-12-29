package main

import (
	"context"
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// una regola custom valida, come la passerebbe l'orchestratore nella config.
const regolaCustom = `[{"id":"custom-marker","kind":"custom","titolo":"Marcatore custom","gravita":"high","match":[{"dove":"corpo","parole":["customtoken"]}]}]`

func TestRegoleEstendonoBuiltin(t *testing.T) {
	resp := []any{
		risposta("https://ex.test/.git/HEAD", 200, nil, "ref: refs/heads/main\n"),
		risposta("https://ex.test/x", 200, nil, "qui c'e' un CUSTOMTOKEN nascosto"),
	}
	out := esegui(t, `{"rules":`+regolaCustom+`}`, resp)
	if findingPer(out, "custom-marker") == nil {
		t.Fatal("la regola custom deve combaciare")
	}
	if findingPer(out, "exposed-git-head") == nil {
		t.Fatal("estendendo, le regole builtin devono restare attive")
	}
}

func TestRegoleSostituisconoBuiltin(t *testing.T) {
	resp := []any{
		risposta("https://ex.test/.git/HEAD", 200, nil, "ref: refs/heads/main\n"),
		risposta("https://ex.test/x", 200, nil, "qui c'e' un CUSTOMTOKEN nascosto"),
	}
	out := esegui(t, `{"rules":`+regolaCustom+`,"replace_builtin":true}`, resp)
	if findingPer(out, "custom-marker") == nil {
		t.Fatal("la regola custom deve combaciare anche sostituendo")
	}
	if findingPer(out, "exposed-git-head") != nil {
		t.Fatal("con replace_builtin le regole builtin non devono scattare")
	}
}

func TestRegoleDallaPortaIngresso(t *testing.T) {
	resp := []any{
		risposta("https://ex.test/.git/HEAD", 200, nil, "ref: refs/heads/main\n"),
		risposta("https://ex.test/x", 200, nil, "qui c'e' un CUSTOMTOKEN"),
	}
	// Le regole arrivano sulla porta rules come lista gia' decodificata, come
	// le passerebbe un nodo a monte.
	var regole []any
	_ = json.Unmarshal([]byte(regolaCustom), &regole)
	out, err := detect{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{}`),
		Data:   map[string]any{"responses": resp, "rules": regole},
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if findingPer(out, "custom-marker") == nil {
		t.Fatal("la regola dalla porta rules deve combaciare")
	}
	if findingPer(out, "exposed-git-head") == nil {
		t.Fatal("le regole builtin devono restare attive")
	}
}

func TestRegolePortaComeTesto(t *testing.T) {
	resp := []any{risposta("https://ex.test/x", 200, nil, "qui c'e' un CUSTOMTOKEN")}
	// Anche come testo JSON (es. corpo grezzo di una risposta http).
	out, err := detect{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{}`),
		Data:   map[string]any{"responses": resp, "rules": regolaCustom},
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if findingPer(out, "custom-marker") == nil {
		t.Fatal("la regola dalla porta rules (testo) deve combaciare")
	}
}

func TestRegoleInvalideDannoErrore(t *testing.T) {
	// ID con spazio e maiuscole: Compila lo rifiuta -> Execute deve fallire.
	cfg := `{"rules":[{"id":"ID NON valido","kind":"x","titolo":"t","gravita":"high","match":[{"dove":"corpo","parole":["x"]}]}]}`
	_, err := detect{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(cfg)})
	if err == nil {
		t.Fatal("regole non valide devono dare errore")
	}
}
