package main

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPIgnoraDinamico(t *testing.T) {
	var n atomic.Int32
	versione := atomic.Value{}
	versione.Store("v1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		i := n.Add(1)
		fmt.Fprintf(w, `<html><input name="csrf_token" value="tok%d"><p>%s</p><small>%s</small></html>`,
			i, versione.Load(), time.Unix(int64(i)*1000, 0).UTC().Format(time.RFC3339))
	}))
	defer srv.Close()
	regole := []string{`name="csrf_token" value="[^"]*"`, `[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]+Z`}
	w := watch{Tipo: "http", Bersaglio: srv.URL + "/login?next=%2Fadmin&token=segreto", Ignora: regole}

	leggi := func() map[string]any {
		f := findings(t, esegui(t, config{Watches: []watch{w}}, nil))[0]
		return f
	}
	a, b := leggi(), leggi()
	if a["evidence"].(map[string]any)["fingerprint"] != b["evidence"].(map[string]any)["fingerprint"] {
		t.Fatal("con le parti dinamiche ignorate l'impronta deve restare uguale")
	}
	if a["title"] != b["title"] {
		t.Fatal("titolo diverso fra due run uguali: l'host vedrebbe un cambio")
	}
	chiave := a["key"].(string)
	if strings.Contains(chiave, "segreto") || !strings.HasPrefix(chiave, "http/"+srv.URL+"/login?") {
		t.Fatalf("la Key non deve contenere la query: %s", chiave)
	}
	if a["asset"] != srv.URL {
		t.Fatalf("asset: %v", a["asset"])
	}
	ev, _ := json.Marshal(a)
	if strings.Contains(string(ev), "segreto") || strings.Contains(string(ev), "tok1") {
		t.Fatalf("query o contenuto nel finding: %s", ev)
	}

	versione.Store("v2")
	if c := leggi(); c["evidence"].(map[string]any)["fingerprint"] == a["evidence"].(map[string]any)["fingerprint"] || c["title"] == a["title"] {
		t.Fatal("un cambio vero deve cambiare impronta e titolo")
	}

	w.Ignora = nil
	x, y := leggi(), leggi()
	if x["evidence"].(map[string]any)["fingerprint"] == y["evidence"].(map[string]any)["fingerprint"] {
		t.Fatal("senza regole il token cambia l'impronta")
	}
}

func TestHTTPLimiteByte(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a", 5000)))
	}))
	defer srv.Close()
	f := findings(t, esegui(t, config{Watches: []watch{{Tipo: "http", Bersaglio: srv.URL}}, MaxByte: 1000}, nil))[0]
	ev := f["evidence"].(map[string]any)
	if ev["truncated"] != true || fmt.Sprint(ev["bytes"]) != "1000" {
		t.Fatalf("limite: %v", ev)
	}
}

func TestHTTPSConRadici(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer srv.Close()
	// Senza radici il certificato di httptest non e' valido.
	out := esegui(t, config{Watches: []watch{{Tipo: "http", Bersaglio: srv.URL}}}, nil)
	if out.Data["result"].(map[string]any)["complete"] != false {
		t.Fatal("certificato non valido accettato senza insecure_tls")
	}
	out = esegui(t, config{Watches: []watch{{Tipo: "http", Bersaglio: srv.URL, TLSInsicuro: true}}}, nil)
	if out.Data["result"].(map[string]any)["complete"] != true {
		t.Fatalf("insecure_tls: %v", out.Data["result"])
	}
	radiciTLS = x509.NewCertPool()
	radiciTLS.AddCert(srv.Certificate())
	defer func() { radiciTLS = nil }()
	if out = esegui(t, config{Watches: []watch{{Tipo: "http", Bersaglio: srv.URL}}}, nil); out.Data["result"].(map[string]any)["complete"] != true {
		t.Fatalf("con le radici: %v", out.Data["result"])
	}
}
