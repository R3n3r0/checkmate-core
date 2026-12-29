package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func esegui(t *testing.T, cfg config, dati map[string]any) plugincontract.Output {
	t.Helper()
	raw, _ := json.Marshal(cfg)
	out, err := changewatch{}.Execute(context.Background(), plugincontract.Input{Config: raw, Data: dati})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func findings(t *testing.T, out plugincontract.Output) []map[string]any {
	t.Helper()
	v, ok := out.Data[plugincontract.FindingsPort]
	if !ok {
		t.Fatalf("findings non emesso: %v", out.Data["result"])
	}
	var fs []map[string]any
	for _, f := range v.([]any) {
		fs = append(fs, f.(map[string]any))
	}
	return fs
}

func impronta(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
