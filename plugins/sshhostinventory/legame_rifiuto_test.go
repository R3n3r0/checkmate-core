package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestSegretoSenzaLegameSSH(t *testing.T) {
	t.Setenv("PLUGIN_SECRET_HOSTS", "T_SSH_PW@*.corp.example.com")
	t.Setenv("T_SSH_PW", "segreto")
	raw, _ := json.Marshal(map[string]any{"host": "192.0.2.10", "user": "audit", "password_env": "T_SSH_PW", "host_key_fingerprints": []string{"SHA256:OI2JPrrTzKPRMkpK6QWOgtMKFpSVO98S/tJkxjhip6c"}})
	_, err := sshhostinventory{}.Execute(context.Background(), plugincontract.Input{Config: raw})
	if err == nil || !strings.Contains(err.Error(), "T_SSH_PW@192.0.2.10") {
		t.Fatalf("err = %v", err)
	}
}
