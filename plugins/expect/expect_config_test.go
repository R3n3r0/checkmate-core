package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestExpectConfigNonValida(t *testing.T) {
	casi := map[string]string{
		"senza chiave":      `{"compare":["v"]}`,
		"senza confronti":   `{"key":"host"}`,
		"confronto vuoto":   `{"key":"host","compare":["=x"]}`,
		"confronto storpio": `{"key":"host","compare":["v="]}`,
	}
	for nome, cfg := range casi {
		t.Run(nome, func(t *testing.T) {
			_, err := expect{}.Execute(context.Background(), plugincontract.Input{
				Config: json.RawMessage(cfg),
				Data:   map[string]any{"actual": map[string]any{"host": "h"}, "expected": map[string]any{"host": "h"}},
			})
			if err == nil {
				t.Fatal("config non valida accettata")
			}
		})
	}
}

func TestExpectChiaveAssente(t *testing.T) {
	_, err := expect{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"key":"host","compare":["v"]}`),
		Data: map[string]any{
			"actual":   []any{map[string]any{"nome": "h"}},
			"expected": []any{map[string]any{"host": "h"}},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "host") {
		t.Fatalf("atteso un errore che nomini la colonna chiave, ho %v", err)
	}
}

func TestExpectIngressiMancanti(t *testing.T) {
	_, err := expect{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"key":"host","compare":["v"]}`),
		Data:   map[string]any{"actual": map[string]any{"host": "h"}},
	})
	if err == nil || !strings.Contains(err.Error(), "expected") {
		t.Fatalf("atteso un errore sulla porta expected, ho %v", err)
	}
}
