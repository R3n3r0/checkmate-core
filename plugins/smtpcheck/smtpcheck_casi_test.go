package main

import (
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

func TestSoloHELO(t *testing.T) {
	s := &serverFinto{banner: "220 vecchio.test SMTP"}
	porta := avvia(t, s)
	out, err := esegui(t, cfgLocale(porta, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	fs, _ := findings(t, out)
	if fs["starttls-missing"] == nil {
		t.Errorf("starttls-missing atteso con solo HELO: %v", fs)
	}
	if out.Data["result"].(map[string]any)["esmtp"] != false {
		t.Error("esmtp dovrebbe essere false")
	}
}

func TestBannerDiRifiuto(t *testing.T) {
	s := &serverFinto{banner: "554 5.7.1 il tuo IP e' in blacklist"}
	porta := avvia(t, s)
	out, err := esegui(t, cfgLocale(porta, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findings(t, out); ok {
		t.Fatal("findings emessi senza aver potuto controllare")
	}
	res := out.Data["result"].(map[string]any)
	if res["banner_code"] != float64(554) || res["complete"] != false {
		t.Errorf("result: %v", res)
	}
}

func TestIrraggiungibile(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	porta := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	if _, err := esegui(t, cfgLocale(porta, nil), nil); err == nil {
		t.Fatal("atteso un errore su porta chiusa")
	}
	s := &serverFinto{chiudiPrima: true}
	porta = avvia(t, s)
	if _, err := esegui(t, cfgLocale(porta, nil), nil); err == nil || !strings.Contains(err.Error(), "senza banner") {
		t.Fatalf("server che chiude: %v", err)
	}
}

func TestTimeout(t *testing.T) {
	s := &serverFinto{silenzio: true}
	porta := avvia(t, s)
	inizio := time.Now()
	_, err := esegui(t, map[string]any{"host": "127.0.0.1", "port": porta, "timeout_ms": 300}, nil)
	if err == nil || !strings.Contains(err.Error(), "tempo scaduto") {
		t.Fatalf("atteso tempo scaduto, avuto %v", err)
	}
	if time.Since(inizio) > 3*time.Second {
		t.Error("il timeout non e' stato rispettato")
	}
}

func TestRispostaTroppoLunga(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		for i := 0; i < 200; i++ {
			io.WriteString(c, "220-ancora\r\n")
		}
	}()
	porta := ln.Addr().(*net.TCPAddr).Port
	if _, err := esegui(t, cfgLocale(porta, nil), nil); err == nil || !strings.Contains(err.Error(), "righe") {
		t.Fatalf("attesa la protezione sulle righe, avuto %v", err)
	}
}

func TestMetadataBloccati(t *testing.T) {
	_, err := esegui(t, map[string]any{"host": "169.254.169.254", "timeout_ms": 1000}, nil)
	if err == nil || !errors.Is(err, netguard.ErrBloccato) && !strings.Contains(err.Error(), "bloccata") {
		t.Fatalf("atteso il blocco netguard, avuto %v", err)
	}
}

func TestHostDalDato(t *testing.T) {
	s := &serverFinto{banner: "220 mx.test ESMTP", ehlo: []string{"STARTTLS"}, starttls: true, ehloTLS: []string{}}
	porta := avvia(t, s)
	out, err := esegui(t, map[string]any{"host_path": "riga.ip", "port": porta}, map[string]any{
		"host": map[string]any{"riga": map[string]any{"ip": "127.0.0.1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.Data["result"].(map[string]any)["host"] != "127.0.0.1" {
		t.Errorf("host: %v", out.Data["result"])
	}
}
