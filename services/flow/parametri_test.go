package flow

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
)

func TestValidaParametri(t *testing.T) {
	ok := []dto.WorkflowParam{
		{Name: "domain", Type: ParamString, Required: true},
		{Name: "ports", Type: ParamList, Default: []any{"80", "443"}},
	}
	if err := ValidaParametri(ok); err != nil {
		t.Fatal(err)
	}
	casi := map[string][]dto.WorkflowParam{
		"nome":      {{Name: "Domain", Type: ParamString}},
		"ripetuto":  {{Name: "a", Type: ParamString}, {Name: "a", Type: ParamList}},
		"tipo":      {{Name: "a", Type: "int"}},
		"default":   {{Name: "a", Type: ParamString, Default: []any{"x"}}},
		"controllo": {{Name: "a", Type: ParamString, Title: "a‮b"}},
	}
	for nome, defs := range casi {
		var pe *ParametriError
		if err := ValidaParametri(defs); !errors.As(err, &pe) {
			t.Errorf("%s: err = %v", nome, err)
		}
	}
}

func TestRisolviParametri(t *testing.T) {
	defs := []dto.WorkflowParam{
		{Name: "domain", Type: ParamString, Required: true},
		{Name: "ports", Type: ParamList, Default: []any{"80", "443"}},
		{Name: "note", Type: ParamString},
	}
	v, err := RisolviParametri(defs, map[string]any{"domain": "  Example.com ", "note": ""})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"domain": "Example.com", "ports": []any{"80", "443"}}
	if !reflect.DeepEqual(v, want) {
		t.Fatalf("valori = %#v", v)
	}
	// Una lista scritta come testo, con doppioni e vuoti.
	v, err = RisolviParametri(defs, map[string]any{"domain": "a.example", "ports": "22, 80,\n22,"})
	if err != nil || !reflect.DeepEqual(v["ports"], []any{"22", "80"}) {
		t.Fatalf("ports = %#v, %v", v["ports"], err)
	}
	for nome, dati := range map[string]map[string]any{
		"mancante":     {},
		"vuoto":        {"domain": " "},
		"sconosciuto":  {"domain": "a.example", "dominio": "b"},
		"tipo":         {"domain": []any{"a"}},
		"controllo":    {"domain": "a\x00b"},
		"troppo lungo": {"domain": strings.Repeat("a", MaxValoreBytes+1)},
	} {
		var pe *ParametriError
		if _, err := RisolviParametri(defs, dati); !errors.As(err, &pe) {
			t.Errorf("%s: err = %v", nome, err)
		}
	}
	if v, err := RisolviParametri(nil, nil); v != nil || err != nil {
		t.Fatalf("senza parametri: %v, %v", v, err)
	}
}

func TestSostituisciParametri(t *testing.T) {
	valori := map[string]any{"domain": "example.com", "ports": []any{"80", "443"}, "q": `x", "evil": "1`}
	casi := []struct{ in, out string }{
		{`{"url":"https://blog.example.com/"}`, `{"url":"https://blog.example.com/"}`},
		{`{"domain":"{{params.domain}}"}`, `{"domain":"example.com"}`},
		{`{"url":"https://{{ params.domain }}/x?a=1&b=2"}`, `{"url":"https://example.com/x?a=1&b=2"}`},
		{`{"ports":"{{params.ports}}"}`, `{"ports":["80","443"]}`},
		{`{"hosts":["a.example","{{params.ports}}"]}`, `{"hosts":["a.example","80","443"]}`},
		{`{"keep":[["{{params.domain}}"]]}`, `{"keep":[["example.com"]]}`},
		{`{"domain":"{{params.domain}}","resolver":"{{params.manca}}","n":1}`, `{"domain":"example.com","n":1}`},
		{`{"x":"a{{params.manca}}b"}`, `{"x":"ab"}`},
		{`{"title":"{{params.q}}"}`, `{"title":"x\", \"evil\": \"1"}`},
		{`{"n":12345678901234567890}`, `{"n":12345678901234567890}`},
	}
	for _, c := range casi {
		got, err := SostituisciParametri(c.in, valori)
		if err != nil {
			t.Errorf("%s: %v", c.in, err)
			continue
		}
		var a, b any
		if err := json.Unmarshal([]byte(got), &a); err != nil {
			t.Fatalf("%s: JSON non valido %s", c.in, got)
		}
		_ = json.Unmarshal([]byte(c.out), &b)
		if !reflect.DeepEqual(a, b) || (!strings.Contains(c.in, "{{") && got != c.in) {
			t.Errorf("%s → %s, atteso %s", c.in, got, c.out)
		}
	}
	if _, err := SostituisciParametri(`{"x":"porte {{params.ports}}"}`, valori); err == nil {
		t.Fatal("una lista dentro un testo va rifiutata")
	}
}

func TestAmbito(t *testing.T) {
	if Ambito(nil, nil) != "" {
		t.Fatal("senza valori l'ambito è vuoto")
	}
	a := Ambito(nil, map[string]any{"domain": "a.example", "ports": []any{"80"}})
	b := Ambito(nil, map[string]any{"ports": []any{"80"}, "domain": "a.example"})
	c := Ambito(nil, map[string]any{"domain": "b.example", "ports": []any{"80"}})
	if a != b || a == c || len(a) != 64 {
		t.Fatalf("ambiti %s %s %s", a, b, c)
	}
}
