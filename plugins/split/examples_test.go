package main

import (
	"context"
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/examplekit"
)

func TestEsempi(t *testing.T) {
	m := split{}.Manifest()
	examplekit.Verifica(t, m, func(raw json.RawMessage) error {
		var c config
		return examplekit.Stretto(raw, &c)
	})

	// Ogni esempio, sul dato che la sua descrizione racconta, produce i giri
	// attesi.
	casi := []struct {
		in   any
		giri int
	}{
		{"192.0.2.10, 192.0.2.11, 192.0.2.12", 3},
		{map[string]any{"hosts": []any{map[string]any{"name": "www.example.com"}, map[string]any{"name": "api.example.com"}}}, 2},
		{"example.com\nexample.net\n\nexample.org\n", 3},
	}
	if len(casi) != len(m.Examples) {
		t.Fatalf("%d casi per %d esempi", len(casi), len(m.Examples))
	}
	for i, c := range casi {
		out, err := split{}.Execute(context.Background(), plugincontract.Input{Config: m.Examples[i].Config, Data: map[string]any{"in": c.in}})
		if err != nil {
			t.Fatalf("%s: %v", m.Examples[i].Title, err)
		}
		if len(out.Items) != c.giri {
			t.Errorf("%s: %d giri, attesi %d", m.Examples[i].Title, len(out.Items), c.giri)
		}
	}
}
