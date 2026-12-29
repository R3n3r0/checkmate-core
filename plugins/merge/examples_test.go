package main

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/examplekit"
)

func TestEsempi(t *testing.T) {
	m := merge{}.Manifest()
	examplekit.Verifica(t, m, func(raw json.RawMessage) error {
		var c config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		_, err := c.nomi()
		return err
	})

	a := map[string]any{"host": "192.0.2.10", "open_csv": "22,443"}
	b := map[string]any{"host": "192.0.2.10", "days_left": 12.0}
	c := map[string]any{"host": "192.0.2.10", "missing": []any{"content-security-policy"}}
	attesi := []map[string]any{
		{"porte": a, "tls": b},
		{"tls": a, "header": b},
		{"porte": a, "tls": b, "header": c},
	}
	if len(attesi) != len(m.Examples) {
		t.Fatalf("%d casi per %d esempi", len(attesi), len(m.Examples))
	}
	for i, atteso := range attesi {
		dati := map[string]any{"a": a, "b": b}
		if len(atteso) == 3 {
			dati["c"] = c
		}
		out, err := merge{}.Execute(context.Background(), plugincontract.Input{Config: m.Examples[i].Config, Data: dati})
		if err != nil {
			t.Fatalf("%s: %v", m.Examples[i].Title, err)
		}
		if !reflect.DeepEqual(out.Data["out"], atteso) {
			t.Errorf("%s: %#v", m.Examples[i].Title, out.Data["out"])
		}
	}
}

func TestSeiIngressi(t *testing.T) {
	if n := len(merge{}.Manifest().Inputs); n != 6 {
		t.Fatalf("%d ingressi, attesi 6", n)
	}
	dati := map[string]any{"a": 1.0, "c": 3.0, "f": 6.0}
	out, err := merge{}.Execute(context.Background(), plugincontract.Input{Data: dati})
	if err != nil {
		t.Fatal(err)
	}
	// Senza config i campi hanno il nome della porta; le porte vuote mancano.
	if atteso := (map[string]any{"a": 1.0, "c": 3.0, "f": 6.0}); !reflect.DeepEqual(out.Data["out"], atteso) {
		t.Errorf("%#v", out.Data["out"])
	}
}

func TestNomiNonValidi(t *testing.T) {
	casi := map[string]string{
		`{"name_a":"x","name_c":"x"}`:                  "stesso nome",
		`{"name_b":"a"}`:                               "stesso nome", // b chiamato come il default di a
		`{"name_d":"` + strings.Repeat("n", 65) + `"}`: "al massimo",
		`{"name_e":"a\nb"}`:                            "a capo",
	}
	for raw, atteso := range casi {
		_, err := merge{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(raw), Data: map[string]any{"a": 1.0}})
		if err == nil || !strings.Contains(err.Error(), atteso) {
			t.Errorf("%s: %v, atteso errore con %q", raw, err, atteso)
		}
	}
}
