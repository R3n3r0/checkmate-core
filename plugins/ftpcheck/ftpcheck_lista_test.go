package main

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestSoloPASVConIndirizzoEsterno(t *testing.T) {
	// Il server dichiara 10.9.9.9 in PASV: il plugin deve ignorarlo e
	// collegarsi all'indirizzo di controllo.
	s := &serverFinto{banner: []string{"220 FTP"}, feat: []string{"AUTH TLS"}, anonimo: true, soloPASV: true, pasvIP: "10.9.9.9", voci: 3}
	porta := avvia(t, s)
	out, err := esegui(t, cfg(porta, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	res := out.Data["result"].(map[string]any)
	if v := res["entries"].([]any); len(v) != 3 || res["entries_truncated"] != false {
		t.Errorf("elenco: %v (%v)", v, res["list_error"])
	}
}

func TestSaltaLista(t *testing.T) {
	s := &serverFinto{banner: []string{"220 FTP"}, feat: []string{"AUTH TLS"}, anonimo: true, voci: 3}
	porta := avvia(t, s)
	out, err := esegui(t, cfg(porta, map[string]any{"skip_list": true}), nil)
	if err != nil {
		t.Fatal(err)
	}
	fs, _ := findings(t, out)
	if fs["anonymous-login"] == nil {
		t.Error("anonymous-login atteso")
	}
	for _, c := range s.visti() {
		if c == "LIST" || c == "PWD" {
			t.Errorf("%s con skip_list", c)
		}
	}
}

func TestListSenzaFine(t *testing.T) {
	s := &serverFinto{banner: []string{"220 FTP"}, feat: []string{"AUTH TLS"}, anonimo: true, voci: 2, senzaFine: true}
	porta := avvia(t, s)
	inizio := time.Now()
	out, err := esegui(t, cfg(porta, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(inizio) > 6*time.Second {
		t.Error("attesa del 226 non limitata")
	}
	if _, ok := findings(t, out); !ok {
		t.Error("findings assente")
	}
}

func TestBannerDiRifiuto(t *testing.T) {
	s := &serverFinto{banner: []string{"421 Troppi utenti, riprova"}}
	porta := avvia(t, s)
	out, err := esegui(t, cfg(porta, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findings(t, out); ok {
		t.Fatal("findings emessi senza controllo")
	}
}

func TestIrraggiungibile(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	porta := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	if _, err := esegui(t, cfg(porta, nil), nil); err == nil {
		t.Fatal("atteso errore")
	}
	s := &serverFinto{silenzio: true}
	porta = avvia(t, s)
	if _, err := esegui(t, cfg(porta, map[string]any{"timeout_ms": 300}), nil); err == nil || !strings.Contains(err.Error(), "tempo scaduto") {
		t.Fatalf("atteso tempo scaduto: %v", err)
	}
}

func TestMetadataBloccati(t *testing.T) {
	_, err := esegui(t, map[string]any{"host": "169.254.169.254", "timeout_ms": 1000}, nil)
	if err == nil || !strings.Contains(err.Error(), "bloccata") {
		t.Fatalf("atteso il blocco netguard: %v", err)
	}
}

func TestHostDalDato(t *testing.T) {
	s := &serverFinto{banner: []string{"220 FTP"}, feat: []string{"AUTH TLS"}}
	porta := avvia(t, s)
	out, err := esegui(t, map[string]any{"host_path": "ip", "port": porta}, map[string]any{"host": map[string]any{"ip": "127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if out.Data["result"].(map[string]any)["host"] != "127.0.0.1" {
		t.Error("host non letto dal dato")
	}
}
