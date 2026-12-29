package main

import (
	"context"
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// impostaPorte punta le sonde ai responder finti per la durata del test.
func impostaPorte(t *testing.T, p map[string]int) {
	t.Helper()
	vecchie := porteSonda
	porteSonda = p
	t.Cleanup(func() { porteSonda = vecchie })
}

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) plugincontract.Output {
	t.Helper()
	raw, _ := json.Marshal(cfg)
	out, err := lanDiscovery{}.Execute(context.Background(), plugincontract.Input{Config: raw, Data: dati})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return out
}

func chiavi(t *testing.T, out plugincontract.Output) map[string]map[string]any {
	t.Helper()
	l, ok := out.Data[plugincontract.FindingsPort].([]any)
	if !ok {
		t.Fatalf("uscita findings assente: %v", out.Data["result"])
	}
	m := map[string]map[string]any{}
	for _, x := range l {
		f := x.(map[string]any)
		if f["kind"] != kind {
			t.Errorf("kind %v inatteso", f["kind"])
		}
		m[f["key"].(string)] = f
	}
	return m
}
