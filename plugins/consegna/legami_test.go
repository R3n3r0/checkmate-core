package consegna

import (
	"strings"
	"testing"
)

func TestSegretoPer(t *testing.T) {
	t.Setenv("TOK_PROVA", "valore-segreto")
	t.Setenv("PLUGIN_SECRET_HOSTS", "TOK_PROVA@jira.example.com")
	if v, err := SegretoPer("api_token_env", "TOK_PROVA", "https://jira.example.com/rest"); err != nil || v != "valore-segreto" {
		t.Fatalf("host legato: %q, %v", v, err)
	}
	_, err := SegretoPer("api_token_env", "TOK_PROVA", "https://evil.example.net")
	if err == nil || !strings.Contains(err.Error(), "TOK_PROVA@evil.example.net") || strings.Contains(err.Error(), "valore-segreto") {
		t.Fatalf("host non legato: %v", err)
	}
}
