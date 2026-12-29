package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) (plugincontract.Output, error) {
	t.Helper()
	b, _ := json.Marshal(cfg)
	out, err := ftpcheck{}.Execute(context.Background(), plugincontract.Input{Config: b, Data: dati})
	if err != nil {
		return out, err
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("output non serializzabile: %v", err)
	}
	var back plugincontract.Output
	json.Unmarshal(raw, &back)
	return back, nil
}

func findings(t *testing.T, out plugincontract.Output) (map[string]map[string]any, bool) {
	t.Helper()
	v, ok := out.Data[plugincontract.FindingsPort]
	if !ok {
		return nil, false
	}
	m := map[string]map[string]any{}
	for _, x := range v.([]any) {
		f := x.(map[string]any)
		if f["kind"] != "ftp" || f["asset"] != "127.0.0.1" || f["protocol"] != "tcp" {
			t.Errorf("finding inatteso: %v", f)
		}
		m[f["key"].(string)] = f
	}
	return m, true
}

func cfg(porta int, extra map[string]any) map[string]any {
	c := map[string]any{"host": "127.0.0.1", "port": porta, "timeout_ms": 8000}
	for k, v := range extra {
		c[k] = v
	}
	return c
}

// vietati sono i comandi che il plugin non deve mai mandare.
var vietati = []string{"RETR", "STOR", "STOU", "APPE", "DELE", "RMD", "MKD", "RNFR", "RNTO", "SITE", "CWD", "PORT", "EPRT"}

func controllaComandi(t *testing.T, s *serverFinto) {
	t.Helper()
	for _, c := range s.visti() {
		v := strings.ToUpper(strings.Fields(c + " x")[0])
		for _, x := range vietati {
			if v == x {
				t.Fatalf("comando vietato %q mandato: %v", c, s.visti())
			}
		}
	}
}
