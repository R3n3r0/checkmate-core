package main

import (
	"context"
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/examplekit"
	"go-va-continous-scanner/plugins/xform"
)

func TestEsempi(t *testing.T) {
	m := filter{}.Manifest()
	examplekit.Verifica(t, m, func(raw json.RawMessage) error {
		var c config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		_, err := xform.Condizione{Path: c.Path, Op: c.Op, Value: c.Value}.Valuta(map[string]any{})
		return err
	})

	// Per ogni esempio un dato che passa e uno che non passa.
	casi := []struct {
		passa, no any
	}{
		{map[string]any{"host": "192.0.2.10", "open": []any{22.0}}, map[string]any{"host": "192.0.2.10", "open": []any{}}},
		{map[string]any{"host": "192.0.2.10", "ambiente": "prod"}, map[string]any{"host": "192.0.2.11", "ambiente": "test"}},
		{map[string]any{"open": []any{22.0, 3389.0}}, map[string]any{"open": []any{22.0, 443.0}}},
		{map[string]any{"target": "shop.example.com", "reachable": false}, map[string]any{"target": "www.example.com", "reachable": true}},
		{14.0, 10.0},
	}
	if len(casi) != len(m.Examples) {
		t.Fatalf("%d casi per %d esempi", len(casi), len(m.Examples))
	}
	for i, c := range casi {
		for _, x := range []struct {
			in    any
			passa bool
		}{{c.passa, true}, {c.no, false}} {
			out, err := filter{}.Execute(context.Background(), plugincontract.Input{Config: m.Examples[i].Config, Data: map[string]any{"in": x.in}})
			if err != nil {
				t.Fatalf("%s: %v", m.Examples[i].Title, err)
			}
			if _, ok := out.Data["out"]; ok != x.passa {
				t.Errorf("%s: con %v passa=%v, atteso %v", m.Examples[i].Title, x.in, ok, x.passa)
			}
		}
	}
}
