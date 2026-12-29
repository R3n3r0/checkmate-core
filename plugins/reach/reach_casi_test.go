package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReachModoTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	out := esegui(t, `{"target":"`+ln.Addr().String()+`","mode":"tcp"}`, nil)
	res := out.Data["result"].(map[string]any)
	if res["reachable"] != true {
		t.Fatalf("la porta e' in ascolto: %v", res)
	}
	if res["host"] != "127.0.0.1" {
		t.Errorf("host = %v", res["host"])
	}
}

func TestReachModoDNS(t *testing.T) {
	out := esegui(t, `{"target":"localhost","mode":"dns"}`, nil)
	res := out.Data["result"].(map[string]any)
	if res["reachable"] != true {
		t.Fatalf("localhost deve risolvere: %v", res)
	}
	if len(res["resolved"].([]string)) == 0 {
		t.Error("gli indirizzi risolti vanno riportati")
	}
}

func TestScomponi(t *testing.T) {
	casi := []struct {
		target string
		porta  int
		host   string
		attesa int
	}{
		{"esempio.it", 0, "esempio.it", 443},
		{"http://esempio.it", 0, "esempio.it", 80},
		{"https://esempio.it:8443/x", 0, "esempio.it", 8443},
		{"esempio.it:8080", 0, "esempio.it", 8080},
		// La porta in configurazione vince su quella dedotta.
		{"http://esempio.it", 9000, "esempio.it", 9000},
	}
	for _, c := range casi {
		host, _, porta := scomponi(c.target, c.porta)
		if host != c.host || porta != c.attesa {
			t.Errorf("scomponi(%q,%d) = %s:%d, atteso %s:%d", c.target, c.porta, host, porta, c.host, c.attesa)
		}
	}
}

// Gli endpoint di metadata non sono un bersaglio: escono su "down" con il
// motivo, sia in TCP sia in HTTP, anche se ci si arriva via redirect.
func TestReachRifiutaMetadata(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer srv.Close()

	casi := []string{
		`{"target":"http://169.254.169.254/","mode":"http"}`,
		`{"target":"169.254.169.254","mode":"tcp","port":80}`,
		`{"target":"` + srv.URL + `","mode":"http"}`,
	}
	for _, cfg := range casi {
		out := esegui(t, cfg, nil)
		res, _ := out.Data["result"].(map[string]any)
		if res["reachable"] != false || out.Data["down"] == nil {
			t.Errorf("%s: atteso down, ottenuto %v", cfg, res)
			continue
		}
		if d, _ := res["detail"].(string); !strings.Contains(d, "bloccata") || strings.Contains(d, "meta-data") {
			t.Errorf("%s: dettaglio inatteso: %q", cfg, d)
		}
	}
}
