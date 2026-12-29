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
	m := cast{}.Manifest()
	examplekit.Verifica(t, m, func(raw json.RawMessage) error {
		var c config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		switch c.A {
		case "number", "string", "bool", "list", "json", "object":
			return nil
		}
		return fmt.Errorf("to %q non valido", c.A)
	})

	casi := []struct {
		in, atteso any
	}{
		{"192.0.2.10, 192.0.2.11, 192.0.2.10", []any{"192.0.2.10", "192.0.2.11", "192.0.2.10"}},
		{map[string]any{"host": "192.0.2.10", "open": []any{22.0}}, `{"host":"192.0.2.10","open":[22]}`},
		{map[string]any{"data": `[{"host": "www.example.com"}]`}, []any{map[string]any{"host": "www.example.com"}}},
	}
	if len(casi) != len(m.Examples) {
		t.Fatalf("%d casi per %d esempi", len(casi), len(m.Examples))
	}
	for i, c := range casi {
		out, err := cast{}.Execute(context.Background(), plugincontract.Input{Config: m.Examples[i].Config, Data: map[string]any{"in": c.in}})
		if err != nil {
			t.Fatalf("%s: %v", m.Examples[i].Title, err)
		}
		if !reflect.DeepEqual(out.Data["out"], c.atteso) {
			t.Errorf("%s: %#v, atteso %#v", m.Examples[i].Title, out.Data["out"], c.atteso)
		}
	}
}
