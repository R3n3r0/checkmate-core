package main

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/examplekit"
)

func TestEsempi(t *testing.T) {
	m := csvPlugin{}.Manifest()
	examplekit.Verifica(t, m, func(raw json.RawMessage) error {
		var c config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		if _, err := separatore(c.Separatore); err != nil {
			return err
		}
		switch strings.ToLower(strings.TrimSpace(c.Modo)) {
		case "", "iterate", "table":
		default:
			return fmt.Errorf("mode %q", c.Modo)
		}
		return nil
	})

	casi := []struct {
		prima any
		righe int
		table bool
	}{
		{map[string]any{"host": "192.0.2.10", "ambiente": "prod"}, 3, false},
		{map[string]any{"host": "192.0.2.10", "open_csv": "22,443"}, 2, true},
		{map[string]any{"dominio": "example.com", "owner": "team-web"}, 2, false},
	}
	if len(casi) != len(m.Examples) {
		t.Fatalf("%d casi per %d esempi", len(casi), len(m.Examples))
	}
	for i, c := range casi {
		out, err := csvPlugin{}.Execute(context.Background(), plugincontract.Input{Config: m.Examples[i].Config})
		if err != nil {
			t.Fatalf("%s: %v", m.Examples[i].Title, err)
		}
		righe := out.Items
		if c.table {
			righe, _ = out.Data["out"].([]any)
			if len(out.Items) != 0 {
				t.Errorf("%s: in modo table non si itera", m.Examples[i].Title)
			}
		}
		if len(righe) != c.righe || !reflect.DeepEqual(righe[0], c.prima) {
			t.Errorf("%s: %d righe, prima %#v", m.Examples[i].Title, len(righe), righe)
		}
	}
}
