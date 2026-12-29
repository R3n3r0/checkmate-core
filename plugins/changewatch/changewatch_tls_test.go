package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	cert := srv.Certificate()
	bersaglio := strings.TrimPrefix(srv.URL, "https://")

	out := esegui(t, config{Watches: []watch{
		{Tipo: "tls", Bersaglio: bersaglio},
		{Tipo: "tls", Bersaglio: srv.URL, ImprontaDi: "public-key"},
	}}, nil)
	fs := findings(t, out)
	if len(fs) != 2 {
		t.Fatalf("finding: %v", fs)
	}
	host, porta, _ := net.SplitHostPort(bersaglio)
	if fs[0]["key"] != "tls/"+bersaglio || fs[0]["asset"] != host || fmt.Sprint(fs[0]["port"]) != porta {
		t.Fatalf("finding tls: %v", fs[0])
	}
	if ev := fs[0]["evidence"].(map[string]any); ev["fingerprint"] != impronta(cert.Raw) {
		t.Fatalf("impronta del certificato: %v", ev)
	}
	if fs[1]["key"] != "tls/"+bersaglio+"/public-key" || fs[1]["evidence"].(map[string]any)["fingerprint"] != impronta(cert.RawSubjectPublicKeyInfo) {
		t.Fatalf("impronta della chiave: %v", fs[1])
	}
	if !strings.Contains(fs[0]["title"].(string), impronta(cert.Raw)[:cifreTitolo]) {
		t.Fatalf("il titolo cita l'impronta abbreviata: %v", fs[0]["title"])
	}
	if out.Data["ok"] != true {
		t.Fatal("senza pin e senza errori ok e' emesso")
	}
}

func TestTLSPin(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	giusta := impronta(srv.Certificate().Raw)
	// Con i due punti e in maiuscolo, come la mostrano i browser.
	var coppie []string
	for i := 0; i < len(giusta); i += 2 {
		coppie = append(coppie, strings.ToUpper(giusta[i:i+2]))
	}
	out := esegui(t, config{Watches: []watch{{Tipo: "tls", Bersaglio: srv.URL, Attese: []string{strings.Join(coppie, ":")}}}}, nil)
	if _, ok := out.Data["changed"]; ok || out.Data["ok"] != true {
		t.Fatalf("pin giusto: %v", out.Data)
	}
	if f := findings(t, out)[0]; f["severity"] != "info" {
		t.Fatalf("pin giusto: %v", f)
	}

	sbagliata := strings.Repeat("0", 64)
	out = esegui(t, config{Watches: []watch{{Tipo: "tls", Bersaglio: srv.URL, Attese: []string{sbagliata}}}, GravitaCambio: "high"}, nil)
	c, ok := out.Data["changed"].(map[string]any)
	if !ok || c["count"] != 1 {
		t.Fatalf("changed non emesso: %v", out.Data)
	}
	cambio := c["changes"].([]map[string]any)[0]
	if cambio["current"] != giusta || cambio["expected"].([]string)[0] != sbagliata {
		t.Fatalf("cambio: %v", cambio)
	}
	if _, ok := out.Data["ok"]; ok {
		t.Fatal("con un cambio ok non e' emesso")
	}
	if f := findings(t, out)[0]; f["severity"] != "high" {
		t.Fatalf("gravita' del cambio: %v", f)
	}
}
