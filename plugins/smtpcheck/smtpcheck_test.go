package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) (plugincontract.Output, error) {
	t.Helper()
	b, _ := json.Marshal(cfg)
	out, err := smtpcheck{}.Execute(context.Background(), plugincontract.Input{Config: b, Data: dati})
	if err != nil {
		return out, err
	}
	// Giro per JSON: e' cosi' che i nodi a valle vedono i dati.
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("output non serializzabile: %v", err)
	}
	var back plugincontract.Output
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	return back, nil
}

func findings(t *testing.T, out plugincontract.Output) (map[string]map[string]any, bool) {
	t.Helper()
	v, ok := out.Data[plugincontract.FindingsPort]
	if !ok {
		return nil, false
	}
	lista, ok := v.([]any)
	if !ok {
		t.Fatalf("findings non e' una lista: %T", v)
	}
	m := map[string]map[string]any{}
	for _, x := range lista {
		f := x.(map[string]any)
		if f["kind"] != "smtp" || f["asset"] != "127.0.0.1" {
			t.Errorf("finding con kind/asset inattesi: %v", f)
		}
		m[f["key"].(string)] = f
	}
	return m, true
}

func cfgLocale(porta int, extra map[string]any) map[string]any {
	c := map[string]any{"host": "127.0.0.1", "port": porta, "timeout_ms": 5000}
	for k, v := range extra {
		c[k] = v
	}
	return c
}

func controllaChiusura(t *testing.T, s *serverFinto) {
	t.Helper()
	for _, c := range s.visti() {
		if strings.HasPrefix(strings.ToUpper(c), "DATA") {
			t.Fatalf("il plugin ha mandato DATA: %v", s.visti())
		}
	}
}

func TestServerModerno(t *testing.T) {
	s := &serverFinto{
		banner:   "220 mx.test ESMTP Postfix (Debian/GNU)",
		ehlo:     []string{"PIPELINING", "SIZE 10240000", "STARTTLS", "8BITMIME"},
		ehloTLS:  []string{"SIZE 10240000", "AUTH PLAIN LOGIN"},
		starttls: true,
		vrfy:     "252 2.0.0 postmaster",
	}
	porta := avvia(t, s)
	out, err := esegui(t, cfgLocale(porta, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	fs, ok := findings(t, out)
	if !ok {
		t.Fatal("uscita findings assente su un controllo riuscito")
	}
	if len(fs) != 1 || fs["banner"] == nil {
		t.Fatalf("attesi solo il banner, avuti %v", fs)
	}
	if fs["banner"]["severity"] != "info" || !strings.Contains(fs["banner"]["title"].(string), "Postfix") {
		t.Errorf("banner: %v", fs["banner"])
	}
	res := out.Data["result"].(map[string]any)
	if res["software"] != "Postfix" || res["starttls"] != true || res["size"] != float64(10240000) {
		t.Errorf("result: %v", res)
	}
	tm := res["tls"].(map[string]any)
	if tm["ok"] != true || !strings.HasPrefix(tm["version"].(string), "TLS") || tm["cert_not_after"] != "2031-01-02T00:00:00Z" {
		t.Errorf("tls: %v", tm)
	}
	if a := tm["auth_mechanisms"].([]any); len(a) != 2 {
		t.Errorf("AUTH dopo TLS: %v", a)
	}
	if v := res["vrfy"].(map[string]any); v["enabled"] != false || v["code"] != float64(252) {
		t.Errorf("vrfy: %v", v)
	}
	if _, c := res["relay"]; c {
		t.Error("test di relay eseguito senza test_relay")
	}
	visti := s.visti()
	if visti[len(visti)-1] != "QUIT" {
		t.Errorf("ultimo comando %q, atteso QUIT", visti[len(visti)-1])
	}
	for _, c := range visti {
		if strings.HasPrefix(c, "MAIL") || strings.HasPrefix(c, "RCPT") {
			t.Errorf("MAIL/RCPT senza test_relay: %v", visti)
		}
	}
	controllaChiusura(t, s)
	var r map[string][]map[string]any
	if err := json.Unmarshal(out.Render, &r); err != nil || len(r["rows"]) == 0 {
		t.Errorf("render non e' una tabella: %s", out.Render)
	}
}

func TestServerDebole(t *testing.T) {
	s := &serverFinto{
		banner: "220 mail.test ESMTP Exim 4.94.2 Tue, 01 Jan 2030",
		ehlo:   []string{"SIZE 52428800", "AUTH=LOGIN", "AUTH PLAIN LOGIN CRAM-MD5", "VRFY", "EXPN"},
		vrfy:   "250 2.1.5 <postmaster@mail.test>",
	}
	porta := avvia(t, s)
	out, err := esegui(t, cfgLocale(porta, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	fs, ok := findings(t, out)
	if !ok {
		t.Fatal("findings assente")
	}
	attese := map[string]string{"banner": "info", "starttls-missing": "medium", "auth-cleartext": "high", "vrfy-enabled": "low"}
	if len(fs) != len(attese) {
		t.Fatalf("finding %v, attesi %v", fs, attese)
	}
	for k, sev := range attese {
		if fs[k] == nil || fs[k]["severity"] != sev {
			t.Errorf("%s: %v (attesa %s)", k, fs[k], sev)
		}
		if fs[k]["port"] != float64(porta) || fs[k]["protocol"] != "tcp" {
			t.Errorf("%s senza porta: %v", k, fs[k])
		}
	}
	mech := fs["auth-cleartext"]["evidence"].(map[string]any)["mechanisms"].([]any)
	if len(mech) != 3 { // LOGIN, PLAIN, CRAM-MD5 senza duplicati
		t.Errorf("meccanismi: %v", mech)
	}
	if ev := fs["vrfy-enabled"]["evidence"].(map[string]any); ev["expn_advertised"] != true || ev["code"] != float64(250) {
		t.Errorf("evidence vrfy: %v", ev)
	}
	if !strings.Contains(fs["banner"]["title"].(string), "Exim 4.94.2") {
		t.Errorf("software non riconosciuto: %v", fs["banner"])
	}
	controllaChiusura(t, s)
}
