package main

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/examplekit"
)

func TestEsempi(t *testing.T) {
	m := collect{}.Manifest()
	examplekit.Verifica(t, m, func(raw json.RawMessage) error {
		var c config
		return examplekit.Stretto(raw, &c)
	})

	finding := func(asset string) any {
		return []any{map[string]any{"asset": asset, "kind": "open-port", "key": "tcp/22", "severity": "info", "title": "Porta 22 aperta"}}
	}
	casi := []struct {
		giri   []any
		attesi int
	}{
		{[]any{finding("192.0.2.10"), finding("192.0.2.11"), nil}, 2},
		{[]any{nil, map[string]any{"target": "shop.example.com", "reachable": false}, nil}, 1},
		{[]any{finding("a.example.com"), finding("b.example.com")}, 2},
	}
	if len(casi) != len(m.Examples) {
		t.Fatalf("%d casi per %d esempi", len(casi), len(m.Examples))
	}
	for i, c := range casi {
		out, err := collect{}.Execute(context.Background(), plugincontract.Input{Config: m.Examples[i].Config, Data: map[string]any{"in": c.giri}})
		if err != nil {
			t.Fatalf("%s: %v", m.Examples[i].Title, err)
		}
		if out.Data["count"] != c.attesi {
			t.Errorf("%s: %v valori, attesi %d", m.Examples[i].Title, out.Data["count"], c.attesi)
		}
	}
	out, _ := collect{}.Execute(context.Background(), plugincontract.Input{Config: m.Examples[1].Config, Data: map[string]any{"in": casi[1].giri}})
	if !reflect.DeepEqual(out.Data["out"], []any{"shop.example.com"}) {
		t.Errorf("siti non raggiungibili: %v", out.Data["out"])
	}
}

// TestScartaListeVuote: con skip_empty un giro che dà [] o {} non entra nella
// lista raccolta.
func TestScartaListeVuote(t *testing.T) {
	cases := []any{[]any{}, map[string]any{}, []int{}, "", nil}
	for _, c := range cases {
		if !vuoto(c) {
			t.Errorf("%#v deve risultare vuoto", c)
		}
	}
	for _, c := range []any{[]any{1}, "x", 0, false, map[string]any{"a": 1}} {
		if vuoto(c) {
			t.Errorf("%#v non deve risultare vuoto", c)
		}
	}
}
