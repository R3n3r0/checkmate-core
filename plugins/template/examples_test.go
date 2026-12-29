package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/examplekit"
)

func TestEsempi(t *testing.T) {
	m := tmpl{}.Manifest()
	examplekit.Verifica(t, m, func(raw json.RawMessage) error {
		var c config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		if strings.TrimSpace(c.Testo) == "" {
			return fmt.Errorf("template vuoto")
		}
		return nil
	})

	casi := []struct {
		in     any
		atteso string
	}{
		{map[string]any{"host": "192.0.2.10", "scanned": 100.0, "open_csv": "22,443"}, "Scansione di 192.0.2.10: 100 porte controllate, aperte: 22,443"},
		{map[string]any{"host": "192.0.2.10", "unexpected_open": []any{3389.0}, "missing_open": []any{}}, "192.0.2.10: porte aperte non previste [3389], porte attese chiuse []"},
		{map[string]any{"target": "shop.example.com", "reachable": false, "detail": "DNS: no such host"}, "shop.example.com non raggiungibile: DNS: no such host"},
	}
	if len(casi) != len(m.Examples) {
		t.Fatalf("%d casi per %d esempi", len(casi), len(m.Examples))
	}
	for i, c := range casi {
		out, err := tmpl{}.Execute(context.Background(), plugincontract.Input{Config: m.Examples[i].Config, Data: map[string]any{"in": c.in}})
		if err != nil {
			t.Fatalf("%s: %v", m.Examples[i].Title, err)
		}
		if out.Data["out"] != c.atteso {
			t.Errorf("%s: %q", m.Examples[i].Title, out.Data["out"])
		}
	}
}
