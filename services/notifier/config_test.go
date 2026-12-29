package notifier

import (
	"errors"
	"testing"
)

// TestValidaCanali: le configurazioni valide passano, quelle sbagliate no.
func TestValidaCanali(t *testing.T) {
	casi := []struct {
		nome string
		cfg  Config
		ok   bool
	}{
		{"webhook con url_env", Config{Channel: CanaleWebhook, URLEnv: "W_URL"}, true},
		{"webhook con url https", Config{Channel: CanaleWebhook, URL: "https://hook.example/x"}, true},
		{"webhook senza destinazione", Config{Channel: CanaleWebhook}, false},
		{"webhook url_env col valore incollato", Config{Channel: CanaleWebhook, URLEnv: "https://hook.example"}, false},
		{"slack con url_env", Config{Channel: CanaleSlack, URLEnv: "SLACK_URL"}, true},
		{"slack con url in chiaro", Config{Channel: CanaleSlack, URL: "https://hooks.slack.com/x"}, false},
		{"teams con url_env", Config{Channel: CanaleTeams, URLEnv: "TEAMS_URL"}, true},
		{"pagerduty con routing_key_env", Config{Channel: CanalePagerDuty, RoutingKeyEnv: "PD_KEY"}, true},
		{"pagerduty senza chiave", Config{Channel: CanalePagerDuty}, false},
		{"email completa", Config{Channel: CanaleEmail, SMTPHost: "smtp.example", From: "a@example", To: []string{"b@example"}}, true},
		{"email senza host", Config{Channel: CanaleEmail, From: "a@example", To: []string{"b@example"}}, false},
		{"email senza destinatari", Config{Channel: CanaleEmail, SMTPHost: "smtp.example", From: "a@example"}, false},
		{"email tls none senza allow", Config{Channel: CanaleEmail, SMTPHost: "s", From: "a@e", To: []string{"b@e"}, TLS: TLSNessuno}, false},
		{"email tls none con allow", Config{Channel: CanaleEmail, SMTPHost: "s", From: "a@e", To: []string{"b@e"}, TLS: TLSNessuno, AllowInsecure: true}, true},
		{"canale ignoto", Config{Channel: "telegram"}, false},
	}
	for _, c := range casi {
		err := c.cfg.Valida()
		if c.ok && err != nil {
			t.Errorf("%s: atteso valida, errore %v", c.nome, err)
		}
		if !c.ok {
			if err == nil {
				t.Errorf("%s: attesa invalida", c.nome)
			} else if !errors.Is(err, ErrValidazione) {
				t.Errorf("%s: errore non avvolto in ErrValidazione: %v", c.nome, err)
			}
		}
	}
}

// TestDefaultSpenta: il default è spento, con i valori di comodo impostati.
func TestDefaultSpenta(t *testing.T) {
	d := Default()
	if d.Enabled {
		t.Fatal("il default deve essere spento")
	}
	if !d.OnOpen {
		t.Fatal("on_open di default acceso")
	}
	if d.Reminder {
		t.Fatal("reminder di default spento")
	}
	if d.TimeoutMs != defaultTimeoutMs || d.SMTPPort != defaultPortaSMTP || d.TLS != TLSStartTLS {
		t.Fatalf("default inattesi: %+v", d)
	}
}
