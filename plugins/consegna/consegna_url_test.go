package consegna

import (
	"strings"
	"testing"
)

func TestBaseURL(t *testing.T) {
	u, err := BaseURL("base_url", " https://jira.example.com/ ", false)
	if err != nil || u.String() != "https://jira.example.com" {
		t.Fatalf("%v %v", u, err)
	}
	for _, raw := range []string{
		"", "http://jira.example.com", "ftp://x", "https://utente:pw@x.example.com",
		"https://x.example.com/?token=1", "https://x.example.com/#f", "jira.example.com", "https://",
	} {
		_, err := BaseURL("base_url", raw, false)
		if err == nil {
			t.Errorf("%q: doveva essere rifiutata", raw)
			continue
		}
		if strings.Contains(err.Error(), "pw") || strings.Contains(err.Error(), "token=1") {
			t.Errorf("%q: l'errore cita la URL: %v", raw, err)
		}
	}
	if _, err := BaseURL("base_url", "http://lab.local:8080", true); err != nil {
		t.Fatalf("http esplicito rifiutato: %v", err)
	}
}

func TestHostAmmesso(t *testing.T) {
	t.Setenv("TEST_HOSTS", "")
	if err := HostAmmesso("TEST_HOSTS", "qualunque"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_HOSTS", "jira.example.com, Altro.example.com.")
	if HostAmmesso("TEST_HOSTS", "altro.example.com") != nil || HostAmmesso("TEST_HOSTS", "evil.example.com") == nil {
		t.Fatal("lista non rispettata")
	}
}

func TestSegreto(t *testing.T) {
	t.Setenv("TEST_TOKEN", "  valore  ")
	if v, err := Segreto("token_env", "TEST_TOKEN"); err != nil || v != "valore" {
		t.Fatalf("%q %v", v, err)
	}
	t.Setenv("TEST_TOKEN_CRLF", "a\r\nX-Inject: 1")
	if _, err := Segreto("token_env", "TEST_TOKEN_CRLF"); err == nil || strings.Contains(err.Error(), "Inject") {
		t.Fatalf("a capo accettato o citato: %v", err)
	}
	if _, err := Segreto("token_env", "ghp_unTokenIncollato-per-errore"); err == nil || strings.Contains(err.Error(), "ghp_") {
		t.Fatalf("valore al posto del nome: %v", err)
	}
	if _, err := Segreto("token_env", "VARIABILE_ASSENTE_XYZ"); err == nil || !strings.Contains(err.Error(), "PLUGIN_ENV_ALLOW") {
		t.Fatalf("variabile assente: %v", err)
	}
}
