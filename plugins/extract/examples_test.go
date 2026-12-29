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
	m := extract{}.Manifest()
	examplekit.Verifica(t, m, func(raw json.RawMessage) error {
		var c config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		if c.Path == "" {
			return fmt.Errorf("path mancante")
		}
		return nil
	})

	casi := []struct {
		in, atteso any
	}{
		{map[string]any{"host": "192.0.2.10", "unexpected_open": []any{3389.0}, "missing_open": []any{}}, "192.0.2.10"},
		{map[string]any{"data": map[string]any{"hosts": []any{"192.0.2.10", "192.0.2.11"}}}, []any{"192.0.2.10", "192.0.2.11"}},
		{map[string]any{"target": "www.example.com", "reachable": true, "resolved": []any{"192.0.2.20", "2001:db8::20"}}, []any{"192.0.2.20", "2001:db8::20"}},
	}
	if len(casi) != len(m.Examples) {
		t.Fatalf("%d casi per %d esempi", len(casi), len(m.Examples))
	}
	for i, c := range casi {
		out, err := extract{}.Execute(context.Background(), plugincontract.Input{Config: m.Examples[i].Config, Data: map[string]any{"in": c.in}})
		if err != nil {
			t.Fatalf("%s: %v", m.Examples[i].Title, err)
		}
		if !reflect.DeepEqual(out.Data["out"], c.atteso) {
			t.Errorf("%s: %#v", m.Examples[i].Title, out.Data["out"])
		}
	}
}
