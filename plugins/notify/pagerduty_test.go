package main

import (
	"strings"
	"testing"
)

func TestPagerDutyUnEventoPerFinding(t *testing.T) {
	t.Setenv("PD_KEY", chiavePD)
	p, url := nuovoPD(t)
	out, err := esegui(t, cfgPD(url, `,"min_severity":"medium"`), map[string]any{"findings": findingTipo})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if out.Data["sent"] != true || out.Data["channel"] != "pagerduty" {
		t.Fatalf("uscite = %v", out.Data)
	}
	if len(p.eventi) != 4 {
		t.Fatalf("attesi 4 eventi (medium in su), ricevuti %d", len(p.eventi))
	}
	gravita := map[string]string{}
	for _, ev := range p.eventi {
		if ev.EventAction != "trigger" || ev.Client != "checkmate" {
			t.Errorf("evento = %+v", ev)
		}
		if len(ev.DedupKey) != 32 || ev.DedupKey != ev.Payload.Details["fingerprint"] {
			t.Errorf("dedup_key %q diversa dall'impronta %v", ev.DedupKey, ev.Payload.Details["fingerprint"])
		}
		gravita[ev.Payload.Details["severity"].(string)] = ev.Payload.Severity
	}
	attese := map[string]string{"critical": "critical", "high": "error", "medium": "warning"}
	for k, v := range attese {
		if gravita[k] != v {
			t.Errorf("gravita' %s → %q, attesa %q", k, gravita[k], v)
		}
	}
	primo := p.eventi[0]
	if primo.Payload.Source != "10.0.0.2" || primo.Payload.Class != "cve" || primo.Payload.Component != "CVE-2024-6387" ||
		primo.Payload.Summary != "[CRITICAL] OpenSSH vulnerabile a CVE-2024-6387 — 10.0.0.2 (22/tcp)" {
		t.Errorf("primo evento = %+v", primo.Payload)
	}
	if strings.Contains(string(out.Render), chiavePD) {
		t.Fatal("la routing key compare nel render")
	}
}

func TestPagerDutyStessaDedupKeyFraRun(t *testing.T) {
	t.Setenv("PD_KEY", chiavePD)
	p, url := nuovoPD(t)
	for i := 0; i < 2; i++ {
		if _, err := esegui(t, cfgPD(url, `,"min_severity":"critical","max_items":1`), map[string]any{"findings": findingTipo}); err != nil {
			t.Fatal(err)
		}
	}
	if len(p.eventi) != 2 || p.eventi[0].DedupKey != p.eventi[1].DedupKey {
		t.Fatalf("eventi = %+v", p.eventi)
	}
}

func TestPagerDutyRitentaSu429(t *testing.T) {
	t.Setenv("PD_KEY", chiavePD)
	p, url := nuovoPD(t)
	p.limita = 2
	if _, err := esegui(t, cfgPD(url, `,"min_severity":"critical","max_items":1`), map[string]any{"findings": findingTipo}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if p.chiamate != 3 || len(p.eventi) != 1 {
		t.Fatalf("chiamate %d, eventi %d", p.chiamate, len(p.eventi))
	}
}

func TestPagerDutyErroreSenzaChiave(t *testing.T) {
	altra := "Zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
	t.Setenv("PD_KEY", altra)
	_, url := nuovoPD(t)
	_, err := esegui(t, cfgPD(url, ``), map[string]any{"findings": findingTipo})
	if err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), altra) {
		t.Fatalf("l'errore riporta la routing key: %v", err)
	}
}

func TestPagerDutyAllarmeDedupDaHash(t *testing.T) {
	t.Setenv("PD_KEY", chiavePD)
	p, url := nuovoPD(t)
	senzaImpronta := map[string]any{"title": "Drift", "severity": "high", "summary": "porta 23 nuova"}
	for i := 0; i < 2; i++ {
		if _, err := esegui(t, cfgPD(url, ``), map[string]any{"alert": senzaImpronta}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := esegui(t, cfgPD(url, ``), map[string]any{"alert": allarmeTipo}); err != nil {
		t.Fatal(err)
	}
	if len(p.eventi) != 3 {
		t.Fatalf("eventi = %d", len(p.eventi))
	}
	a, b, c := p.eventi[0], p.eventi[1], p.eventi[2]
	if a.DedupKey != b.DedupKey || !strings.HasPrefix(a.DedupKey, "checkmate-") || a.Payload.Severity != "error" {
		t.Fatalf("allarme senza impronta: %+v / %+v", a, b)
	}
	if c.DedupKey != allarmeTipo["fingerprint"] || c.Payload.Severity != "critical" {
		t.Fatalf("allarme con impronta: %+v", c)
	}
}
