package main

import (
	"strings"
	"testing"
)

func TestOpenRelay(t *testing.T) {
	s := &serverFinto{
		banner: "220 relay.test ESMTP",
		ehlo:   []string{"STARTTLS"}, ehloTLS: []string{"PIPELINING"}, starttls: true,
	}
	porta := avvia(t, s)
	out, err := esegui(t, cfgLocale(porta, map[string]any{
		"test_relay": true, "relay_from": "scanner@checkmate.example", "relay_to": "sonda@esterno.example",
		"helo_name": "scanner.checkmate.example",
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	fs, ok := findings(t, out)
	if !ok {
		t.Fatal("findings assente")
	}
	f := fs["open-relay"]
	if f == nil || f["severity"] != "critical" {
		t.Fatalf("open-relay mancante: %v", fs)
	}
	if ev := f["evidence"].(map[string]any); ev["rcpt_domain"] != "esterno.example" || ev["over_tls"] != true {
		t.Errorf("evidence: %v", ev)
	}
	visti := s.visti()
	attesi := []string{"EHLO scanner.checkmate.example", "VRFY postmaster", "STARTTLS", "EHLO scanner.checkmate.example",
		"MAIL FROM:<scanner@checkmate.example>", "RCPT TO:<sonda@esterno.example>", "RSET", "QUIT"}
	if strings.Join(visti, "\n") != strings.Join(attesi, "\n") {
		t.Errorf("sequenza dei comandi:\n%v\nattesa:\n%v", visti, attesi)
	}
	controllaChiusura(t, s)
}

func TestRelayChiuso(t *testing.T) {
	s := &serverFinto{banner: "220 mx.test ESMTP", ehlo: []string{"STARTTLS"}, ehloTLS: []string{}, starttls: true,
		rcpt: "554 5.7.1 <sonda@esterno.example>: Relay access denied"}
	porta := avvia(t, s)
	out, err := esegui(t, cfgLocale(porta, map[string]any{"test_relay": true, "relay_from": "a@b.example", "relay_to": "sonda@esterno.example"}), nil)
	if err != nil {
		t.Fatal(err)
	}
	fs, ok := findings(t, out)
	if !ok || fs["open-relay"] != nil {
		t.Fatalf("relay chiuso: findings=%v presente=%v", fs, ok)
	}
	rel := out.Data["result"].(map[string]any)["relay"].(map[string]any)
	if rel["tested"] != true || rel["open"] != false || rel["rcpt_to_code"] != float64(554) {
		t.Errorf("relay: %v", rel)
	}
	v := s.visti()
	if v[len(v)-2] != "RSET" || v[len(v)-1] != "QUIT" {
		t.Errorf("chiusura: %v", v)
	}
}

// Un 4xx (greylisting) non permette di concludere: i finding restano muti,
// altrimenti un open-relay gia' aperto verrebbe chiuso.
func TestRelayInconcludente(t *testing.T) {
	s := &serverFinto{banner: "220 mx.test ESMTP", ehlo: []string{}, rcpt: "450 4.7.1 greylisted, riprova"}
	porta := avvia(t, s)
	out, err := esegui(t, cfgLocale(porta, map[string]any{"test_relay": true, "relay_from": "a@b.example", "relay_to": "c@d.example"}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findings(t, out); ok {
		t.Fatal("findings emessi con test di relay non concluso")
	}
	res := out.Data["result"].(map[string]any)
	if res["complete"] != false || !strings.Contains(res["note"].(string), "relay") {
		t.Errorf("result: %v", res)
	}
	v := s.visti()
	if v[len(v)-2] != "RSET" || v[len(v)-1] != "QUIT" {
		t.Errorf("chiusura: %v", v)
	}
}

func TestMittenteRifiutato(t *testing.T) {
	s := &serverFinto{banner: "220 mx.test ESMTP", ehlo: []string{}, mail: "530 5.7.0 autenticazione richiesta"}
	porta := avvia(t, s)
	out, err := esegui(t, cfgLocale(porta, map[string]any{"test_relay": true, "relay_from": "a@b.example", "relay_to": "c@d.example"}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findings(t, out); !ok {
		t.Fatal("un mittente rifiutato e' un test concluso: findings attesi")
	}
	for _, c := range s.visti() {
		if strings.HasPrefix(c, "RCPT") {
			t.Error("RCPT mandato dopo MAIL rifiutato")
		}
	}
}

// Se l'handshake TLS fallisce, starttls-missing e il test di relay ripetuto
// su una connessione nuova in chiaro.
func TestStartTLSRotto(t *testing.T) {
	s := &serverFinto{banner: "220 mx.test ESMTP", ehlo: []string{"STARTTLS"}, tlsRotto: true, rcpt: "550 no"}
	porta := avvia(t, s)
	out, err := esegui(t, cfgLocale(porta, map[string]any{"test_relay": true, "relay_from": "a@b.example", "relay_to": "c@d.example"}), nil)
	if err != nil {
		t.Fatal(err)
	}
	fs, ok := findings(t, out)
	if !ok {
		t.Fatal("findings assente")
	}
	if f := fs["starttls-missing"]; f == nil || !strings.Contains(f["title"].(string), "negoziazione") {
		t.Errorf("starttls-missing: %v", fs)
	}
	if n := s.numConnessi(); n != 2 {
		t.Errorf("connessioni %d, attese 2", n)
	}
	rel := out.Data["result"].(map[string]any)["relay"].(map[string]any)
	if rel["tested"] != true || rel["over_tls"] != false {
		t.Errorf("relay: %v", rel)
	}
}
