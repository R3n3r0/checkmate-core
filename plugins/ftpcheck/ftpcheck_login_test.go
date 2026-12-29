package main

import (
	"strings"
	"testing"
)

func TestAnonimoConElenco(t *testing.T) {
	s := &serverFinto{
		banner: []string{"220 (vsFTPd 3.0.3)"}, feat: []string{"EPSV", "PASV", "UTF8"},
		anonimo: true, voci: 120,
	}
	porta := avvia(t, s)
	out, err := esegui(t, cfg(porta, map[string]any{"anonymous_password": "sonda@checkmate.example"}), nil)
	if err != nil {
		t.Fatal(err)
	}
	fs, ok := findings(t, out)
	if !ok {
		t.Fatal("findings assente")
	}
	attese := map[string]string{"banner": "info", "anonymous-login": "high", "cleartext-only": "medium"}
	if len(fs) != len(attese) {
		t.Fatalf("finding %v", fs)
	}
	for k, sev := range attese {
		if fs[k] == nil || fs[k]["severity"] != sev {
			t.Errorf("%s: %v", k, fs[k])
		}
	}
	res := out.Data["result"].(map[string]any)
	voci := res["entries"].([]any)
	if len(voci) != maxVoci || res["entries_truncated"] != true || res["pwd"] != "/pub" {
		t.Errorf("elenco: %d voci, troncato %v, pwd %v", len(voci), res["entries_truncated"], res["pwd"])
	}
	if res["auth_tls"] != "no" || res["auth_tls_source"] != "auth" {
		t.Errorf("auth tls: %v", res)
	}
	if p := s.password(); p != "sonda@checkmate.example" {
		t.Errorf("password mandata %q", p)
	}
	controllaComandi(t, s)
	if !strings.Contains(fs["banner"]["title"].(string), "vsFTPd 3.0.3") {
		t.Errorf("banner: %v", fs["banner"])
	}
}

func TestServerProtetto(t *testing.T) {
	s := &serverFinto{
		banner: []string{"220-Benvenuto", "220-Accesso solo autorizzato", "220 ProFTPD Server"},
		feat:   []string{"AUTH TLS", "PBSZ", "PROT", "EPSV"},
	}
	porta := avvia(t, s)
	out, err := esegui(t, cfg(porta, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	fs, ok := findings(t, out)
	if !ok || len(fs) != 1 || fs["banner"] == nil {
		t.Fatalf("attesi solo il banner: %v (%v)", fs, ok)
	}
	res := out.Data["result"].(map[string]any)
	if res["anonymous"] != "no" || res["auth_tls"] != "yes" || res["auth_tls_source"] != "feat" {
		t.Errorf("result: %v", res)
	}
	if !strings.Contains(res["banner"].(string), "ProFTPD") {
		t.Errorf("banner multiriga: %v", res["banner"])
	}
	for _, c := range s.visti() {
		if strings.HasPrefix(c, "AUTH") || strings.HasPrefix(c, "LIST") {
			t.Errorf("comando non necessario: %q", c)
		}
	}
	if s.password() != "" {
		t.Error("PASS mandato dopo un 530 a USER")
	}
}

func TestAuthTLSSuConnessioneDedicata(t *testing.T) {
	s := &serverFinto{banner: []string{"220 FTP"}, authTLS: "234 Procedi con la negoziazione"}
	porta := avvia(t, s)
	out, err := esegui(t, cfg(porta, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	fs, _ := findings(t, out)
	if fs["cleartext-only"] != nil {
		t.Error("cleartext-only con AUTH TLS accettato")
	}
	if out.Data["result"].(map[string]any)["auth_tls"] != "yes" {
		t.Errorf("result: %v", out.Data["result"])
	}
}
