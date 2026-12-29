package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestRedirectVersoHTTPS(t *testing.T) {
	sicuro := serverTLS(t, conHeader(headerBuoni))
	chiaro := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, sicuro.URL+r.URL.Path, http.StatusMovedPermanently)
	}))
	defer chiaro.Close()

	out := esegui(t, `{"url":"`+chiaro.URL+`/login?token=SEGRETO"}`, nil)
	res := out.Data["result"].(map[string]any)
	if res["https_redirect"] != true || res["final_url"] != sicuro.URL+"/login" {
		t.Fatalf("risultato = %v", res)
	}
	if fs := perChiave(t, out); len(fs) != 0 {
		t.Errorf("dopo il redirect gli header sono buoni: %v", fs)
	}
	if b, _ := json.Marshal(res); strings.Contains(string(b), "SEGRETO") {
		t.Errorf("la query non deve finire nel risultato: %s", b)
	}

	// Senza seguire i redirect conta la Location.
	out = esegui(t, `{"url":"`+chiaro.URL+`","follow_redirects":false}`, nil)
	if res := out.Data["result"].(map[string]any); res["https_redirect"] != true || res["status"] != 301 {
		t.Fatalf("senza seguire = %v", res)
	}
}

// Il corpo si legge al massimo per 1 MiB: una risposta enorme non blocca.
func TestCorpoGrande(t *testing.T) {
	srv := serverTLS(t, func(w http.ResponseWriter, _ *http.Request) {
		blocco := []byte(strings.Repeat("x", 64<<10))
		for i := 0; i < 64; i++ { // 4 MiB
			if _, err := w.Write(blocco); err != nil {
				return
			}
		}
	})
	out := esegui(t, `{"url":"`+srv.URL+`","timeout_ms":5000}`, nil)
	if _, c := out.Data["result"].(map[string]any)["error"]; c {
		t.Fatalf("errore inatteso: %v", out.Data["result"])
	}
}

func TestIrraggiungibileSenzaSegreti(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	indirizzo := ln.Addr().String()
	ln.Close()
	out := esegui(t, `{"url":"http://utente:PASSWORD@`+indirizzo+`/x?token=SEGRETO","timeout_ms":2000}`, nil)
	res := out.Data["result"].(map[string]any)
	if res["error"] == nil {
		t.Fatalf("atteso un errore nel risultato: %v", res)
	}
	b, _ := json.Marshal(res)
	if strings.Contains(string(b), "SEGRETO") || strings.Contains(string(b), "PASSWORD") {
		t.Fatalf("segreti nel risultato: %s", b)
	}
	if _, c := out.Data[plugincontract.FindingsPort]; c {
		t.Error("senza risposta l'uscita findings non deve emettere")
	}
}

func TestMetadataBloccati(t *testing.T) {
	out := esegui(t, `{"url":"http://169.254.169.254/latest/meta-data/"}`, nil)
	if e := out.Data["result"].(map[string]any)["error"]; !strings.Contains(e.(string), "netguard") {
		t.Fatalf("atteso il blocco di netguard: %v", e)
	}
}

func TestURLDalDato(t *testing.T) {
	srv := serverTLS(t, conHeader(headerBuoni))
	out := esegui(t, `{"url_path":"sito"}`, map[string]any{"url": map[string]any{"sito": srv.URL}})
	if out.Data["result"].(map[string]any)["status"] != 200 {
		t.Fatalf("risultato = %v", out.Data["result"])
	}
}

func TestNormalizzaURL(t *testing.T) {
	u, err := NormalizzaURL("esempio.it/x")
	if err != nil || u.Scheme != "https" || u.Host != "esempio.it" {
		t.Fatalf("NormalizzaURL = %v, %v", u, err)
	}
	for _, in := range []string{"ftp://esempio.it", "https://", "file:///etc/passwd", strings.Repeat("a", 5000)} {
		if _, err := NormalizzaURL(in); err == nil {
			t.Errorf("NormalizzaURL(%q) doveva fallire", in)
		}
	}
	if _, err := NormalizzaURL("https://u:SEGRETO@%zz/x"); err == nil || strings.Contains(err.Error(), "SEGRETO") {
		t.Errorf("errore = %v", err)
	}
}

// TestCredenzialiNellaURLScartate: user:pass@ nella URL non diventa un
// header Authorization.
func TestCredenzialiNellaURLScartate(t *testing.T) {
	u, err := NormalizzaURL("https://utente:segreto@example.com/x")
	if err != nil {
		t.Fatal(err)
	}
	if u.User != nil || strings.Contains(u.String(), "segreto") {
		t.Errorf("credenziali rimaste nella URL: %s", u.Redacted())
	}
}
