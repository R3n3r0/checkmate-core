package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// La password SMTP va solo agli host a cui l'operatore l'ha legata: il
// controllo arriva prima di qualunque connessione.
func TestSegretoSenzaLegameSMTP(t *testing.T) {
	t.Setenv("SMTP_PW_PROVA", "hunter2")
	t.Setenv("PLUGIN_SECRET_HOSTS", "SMTP_PW_PROVA@smtp.example.com")
	raw, _ := json.Marshal(map[string]any{
		"channel": "email", "smtp_host": "smtp.evil.example", "smtp_password_env": "SMTP_PW_PROVA",
		"username": "u", "from": "a@example.com", "to": []string{"b@example.com"},
	})
	_, err := notify{}.Execute(context.Background(), plugincontract.Input{Config: raw, Data: map[string]any{"in": "x"}})
	if err == nil || !strings.Contains(err.Error(), "SMTP_PW_PROVA@smtp.evil.example") || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("err = %v", err)
	}
}
