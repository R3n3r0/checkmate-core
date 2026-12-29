package main

import (
	"context"
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) (plugincontract.Output, error) {
	t.Helper()
	b, _ := json.Marshal(cfg)
	out, err := ntpcheck{}.Execute(context.Background(), plugincontract.Input{Config: b, Data: dati})
	if err != nil {
		return out, err
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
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
		if f["kind"] != "ntp" || f["asset"] != "127.0.0.1" || f["protocol"] != "udp" {
			t.Errorf("finding inatteso: %v", f)
		}
		m[f["key"].(string)] = f
	}
	return m, true
}

func cfg(porta int, extra map[string]any) map[string]any {
	c := map[string]any{"host": "127.0.0.1", "port": porta, "timeout_ms": 300, "retries": 0}
	for k, v := range extra {
		c[k] = v
	}
	return c
}

const datiReadvar = `version="ntpd 4.2.6p5@1.2349-o Fri Apr 13 2018", processor="x86_64", system="Linux/3.10.0-1160.el7.x86_64", leap=00, stratum=2, precision=-23, rootdelay=0.512, refid=192.0.2.1, clock=0xe1b0, peer=1234, tc=10, mintc=3`
