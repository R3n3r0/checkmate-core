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
	m := listops{}.Manifest()
	examplekit.Verifica(t, m, func(raw json.RawMessage) error {
		var c config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		// Execute rifiuta un'operazione sconosciuta solo con una lista in
		// mano: la si prova su una lista vuota.
		out, err := listops{}.Execute(context.Background(), plugincontract.Input{Config: raw, Data: map[string]any{"in": []any{}}})
		if err == nil && out.Data["out"] == nil {
			return fmt.Errorf("nessuna uscita")
		}
		return err
	})

	servizio := func(porta float64, versione string) any {
		return map[string]any{"port": porta, "service": "http", "product": "nginx", "version": versione}
	}
	host := func(h string) any { return map[string]any{"host": h, "ambiente": "prod"} }
	epss := func(id string, p float64) any {
		return map[string]any{"key": id, "evidence": map[string]any{"epss": map[string]any{"epss": p}}}
	}
	gravita := func(s string) any { return map[string]any{"kind": "open-port", "severity": s} }
	punteggio := func(s float64) any { return map[string]any{"asset": "h", "score": s} }
	venticinque := make([]any, 25)
	for i := range venticinque {
		venticinque[i] = fmt.Sprintf("192.0.2.%d", i+1)
	}
	casi := []struct {
		in, atteso any
	}{
		{[]any{servizio(80, "1.18.0"), servizio(8080, "")}, []any{servizio(80, "1.18.0")}},
		{
			[]any{map[string]any{"name": "www.example.com", "addresses": []any{"192.0.2.20"}}, map[string]any{"name": "api.example.com"}},
			[]any{"www.example.com", "api.example.com"},
		},
		{[]any{host("192.0.2.10"), host("192.0.2.11"), host("192.0.2.10")}, []any{host("192.0.2.10"), host("192.0.2.11")}},
		{venticinque, venticinque[:20]},
		{
			[]any{epss("CVE-2024-0001", 0.97), epss("CVE-2024-0002", 0.12), epss("CVE-2024-0003", 0.5), map[string]any{"key": "CVE-2024-0004"}},
			[]any{epss("CVE-2024-0001", 0.97), epss("CVE-2024-0003", 0.5)},
		},
		{
			[]any{gravita("low"), gravita("critical"), gravita("medium"), gravita("high")},
			[]any{gravita("critical"), gravita("high")},
		},
		{
			[]any{punteggio(9), punteggio(15.75), punteggio(100), punteggio(2.5)},
			[]any{punteggio(100), punteggio(15.75), punteggio(9), punteggio(2.5)},
		},
	}
	if len(casi) != len(m.Examples) {
		t.Fatalf("%d casi per %d esempi", len(casi), len(m.Examples))
	}
	for i, c := range casi {
		out, err := listops{}.Execute(context.Background(), plugincontract.Input{Config: m.Examples[i].Config, Data: map[string]any{"in": c.in}})
		if err != nil {
			t.Fatalf("%s: %v", m.Examples[i].Title, err)
		}
		if !reflect.DeepEqual(out.Data["out"], c.atteso) {
			t.Errorf("%s: %#v", m.Examples[i].Title, out.Data["out"])
		}
	}
}
