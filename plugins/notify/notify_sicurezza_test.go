package main

import (
	"errors"
	"strings"
	"testing"

	"go-va-continous-scanner/plugins/netguard"
)

// Un errore di consegna non deve riportare la URL: puntando url_env a una
// variabile qualunque, il suo valore ricomparirebbe nel messaggio.
func TestNotifyErroreNonRivelaLaURL(t *testing.T) {
	for _, segreto := range []string{"non-una-url-ma-un-segreto", "http://127.0.0.1:1/hooks/T0KEN-SEGRETO"} {
		t.Setenv("TEST_SEGRETO", segreto)
		_, err := esegui(t, `{"channel":"webhook","url_env":"TEST_SEGRETO"}`, map[string]any{"alert": allarmeTipo})
		if err == nil {
			t.Fatalf("%q: la consegna doveva fallire", segreto)
		}
		if strings.Contains(err.Error(), "SEGRETO") || strings.Contains(err.Error(), "segreto") {
			t.Fatalf("l'errore riporta il valore della variabile: %v", err)
		}
	}
}

// La destinazione la sceglie chi scrive il workflow: non deve poter essere un
// endpoint di metadata cloud, ne' via webhook ne' via SMTP.
func TestNotifyRifiutaMetadata(t *testing.T) {
	casi := []string{
		`{"channel":"webhook","url":"http://169.254.169.254/latest/meta-data/"}`,
		`{"channel":"slack","url":"http://[fd00:ec2::254]/"}`,
		`{"channel":"email","smtp_host":"169.254.169.254","smtp_port":25,"tls":"none","allow_insecure":true,"from":"a@b.it","to":["c@d.it"]}`,
		`{"channel":"email","smtp_host":"169.254.169.254","smtp_port":465,"tls":"implicit","from":"a@b.it","to":["c@d.it"]}`,
	}
	for _, cfg := range casi {
		_, err := esegui(t, cfg, map[string]any{"alert": allarmeTipo})
		if !errors.Is(err, netguard.ErrBloccato) {
			t.Errorf("%s: atteso blocco netguard, ottenuto %v", cfg, err)
		}
	}
}
