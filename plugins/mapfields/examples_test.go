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
	m := mapFields{}.Manifest()
	examplekit.Verifica(t, m, func(raw json.RawMessage) error {
		var c config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		if len(c.Fields) == 0 {
			return fmt.Errorf("fields vuoto")
		}
		return nil
	})

	casi := []struct {
		in, atteso any
	}{
		{
			map[string]any{"host": "192.0.2.10", "open": []any{22.0, 443.0}, "closed": []any{80.0}, "duration_ms": 412.0},
			map[string]any{"asset": "192.0.2.10", "porte_aperte": []any{22.0, 443.0}, "durata_ms": 412.0},
		},
		{
			map[string]any{"Indirizzo IP": "192.0.2.10", "Responsabile": "team-web", "Note": "dmz"},
			map[string]any{"host": "192.0.2.10", "owner": "team-web"},
		},
		{
			map[string]any{"data": map[string]any{"version": "2.4.1", "status": map[string]any{"health": "degraded"}}},
			map[string]any{"versione": "2.4.1", "stato": "degraded"},
		},
	}
	if len(casi) != len(m.Examples) {
		t.Fatalf("%d casi per %d esempi", len(casi), len(m.Examples))
	}
	for i, c := range casi {
		out, err := mapFields{}.Execute(context.Background(), plugincontract.Input{Config: m.Examples[i].Config, Data: map[string]any{"in": c.in}})
		if err != nil {
			t.Fatalf("%s: %v", m.Examples[i].Title, err)
		}
		if !reflect.DeepEqual(out.Data["out"], c.atteso) {
			t.Errorf("%s: %#v", m.Examples[i].Title, out.Data["out"])
		}
	}
}
