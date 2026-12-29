package main

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
)

// Un titolo o un asset arrivano da banner e header: in Slack non devono
// poter menzionare il canale ne' camuffare un link.
func TestFindingSlackEscape(t *testing.T) {
	srv, corpi := ricevitore(t)
	cattivi := []any{
		fnd("<http://evil|click>", "open-port", "tcp/80", "critical", "<!channel> @here & <@U123> *grassetto*\n> citazione", 80),
	}
	if _, err := esegui(t, `{"channel":"slack","url":"`+srv.URL+`"}`, map[string]any{"findings": cattivi}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	var slack map[string]any
	_ = json.Unmarshal((*corpi)[0], &slack)
	testo, _ := slack["text"].(string)
	for _, vietato := range []string{"<!channel>", "<http://evil|click>", "<@U123>", "@here", "\n> citazione"} {
		if strings.Contains(testo, vietato) {
			t.Errorf("il testo Slack contiene %q non neutralizzato:\n%s", vietato, testo)
		}
	}
	for _, atteso := range []string{"&lt;!channel&gt;", "&lt;http://evil|click&gt;", "&amp;", "@\u200bhere"} {
		if !strings.Contains(testo, atteso) {
			t.Errorf("il testo Slack non contiene %q:\n%s", atteso, testo)
		}
	}
	if strings.Count(testo, "<") != 0 || strings.Count(testo, ">") != 0 {
		t.Errorf("nessun < o > deve arrivare a Slack:\n%s", testo)
	}
}

func TestFindingEmail(t *testing.T) {
	srv, fine := smtpFinto(t)
	defer srv.Close()
	host, porta, _ := net.SplitHostPort(srv.Addr().String())
	cfg := fmt.Sprintf(`{"channel":"email","smtp_host":%q,"smtp_port":%s,"tls":"none","allow_insecure":true,
		"from":"scanner@esempio.it","to":["ops@esempio.it"],"min_severity":"medium","max_items":2}`, host, porta)

	if _, err := esegui(t, cfg, map[string]any{"findings": findingTipo}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	d := <-fine
	if primaRiga(d.corpo, "Subject:") != "Subject: [CRITICAL] checkmate: 4 finding (2 critical, 1 high, 1 medium) su 3 asset" {
		t.Errorf("oggetto = %q", primaRiga(d.corpo, "Subject:"))
	}
	for _, atteso := range []string{
		"[CRITICAL] 10.0.0.2 (22/tcp) — OpenSSH vulnerabile a CVE-2024-6387",
		"[CRITICAL] 10.0.0.3 (443/tcp) — Altra CVE",
		"… e altri 2",
		"soglia: medium · 1 sotto soglia",
	} {
		if !strings.Contains(d.corpo, atteso) {
			t.Errorf("il messaggio non contiene %q:\n%s", atteso, d.corpo)
		}
	}
	if strings.Contains(d.corpo, "Telnet") {
		t.Errorf("oltre max_items non si elenca:\n%s", d.corpo)
	}
}

// Senza nessuna delle due porte il nodo fallisce dicendo cosa collegare.
func TestFindingNessunIngresso(t *testing.T) {
	_, err := esegui(t, `{"channel":"webhook","url":"http://x/"}`, map[string]any{})
	if err == nil || !strings.Contains(err.Error(), "findings") || !strings.Contains(err.Error(), "alert") {
		t.Fatalf("atteso un errore che nomini le due porte, ho %v", err)
	}
}

// La porta alert resta com'era: stesso corpo del webhook, anche con le nuove
// opzioni impostate (min_severity non si applica all'allarme).
func TestAllarmeInvariato(t *testing.T) {
	srv, corpi := ricevitore(t)
	if _, err := esegui(t, `{"channel":"webhook","url":"`+srv.URL+`","min_severity":"critical","max_items":1}`,
		map[string]any{"alert": map[string]any{"title": "Drift", "severity": "low", "summary": "porta 8080 nuova", "fingerprint": "f1"}}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	var got map[string]any
	_ = json.Unmarshal((*corpi)[0], &got)
	if len(got) != 5 || got["title"] != "Drift" || got["severity"] != "low" || got["summary"] != "porta 8080 nuova" || got["fingerprint"] != "f1" {
		t.Errorf("corpo legacy cambiato: %s", (*corpi)[0])
	}
	if _, ok := got["details"]; !ok {
		t.Errorf("details deve restare nel corpo legacy")
	}
}

// Allarme e finding insieme: il messaggio parla dei finding, l'allarme fa da
// contesto.
func TestFindingConAllarmeDiContesto(t *testing.T) {
	srv, corpi := ricevitore(t)
	if _, err := esegui(t, `{"channel":"webhook","url":"`+srv.URL+`"}`, map[string]any{
		"findings": findingTipo[:1],
		"alert":    map[string]any{"title": "Drift", "severity": "high", "summary": "porta nuova"},
	}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	var got map[string]any
	_ = json.Unmarshal((*corpi)[0], &got)
	if a, _ := got["alert"].(map[string]any); a["title"] != "Drift" {
		t.Errorf("contesto assente: %s", (*corpi)[0])
	}
	if got["findings"] == nil {
		t.Errorf("findings assente: %s", (*corpi)[0])
	}
}
