package main

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/examplekit"
)

func TestEsempi(t *testing.T) {
	m := constant{}.Manifest()
	examplekit.Verifica(t, m, func(raw json.RawMessage) error {
		var c config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		// Il form scrive value come testo: l'esempio deve fare lo stesso.
		var s string
		if err := json.Unmarshal(c.Value, &s); err != nil || s == "" {
			return fmt.Errorf("value deve essere un testo non vuoto")
		}
		return nil
	})

	attesi := []any{
		[]any{"192.0.2.10", "192.0.2.11", "192.0.2.12"},
		"example.com",
		map[string]any{"host": "192.0.2.10", "expected": []any{22.0, 443.0}},
	}
	if len(attesi) != len(m.Examples) {
		t.Fatalf("%d casi per %d esempi", len(attesi), len(m.Examples))
	}
	for i, atteso := range attesi {
		out, err := constant{}.Execute(context.Background(), plugincontract.Input{Config: m.Examples[i].Config})
		if err != nil {
			t.Fatalf("%s: %v", m.Examples[i].Title, err)
		}
		if !reflect.DeepEqual(out.Data["out"], atteso) {
			t.Errorf("%s: %#v", m.Examples[i].Title, out.Data["out"])
		}
	}
}
