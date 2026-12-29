package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) (plugincontract.Output, error) {
	t.Helper()
	b, _ := json.Marshal(cfg)
	return httpcall{}.Execute(context.Background(), plugincontract.Input{Config: b, Data: dati})
}

func TestHTTPCallRispostaJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	out, err := esegui(t, map[string]any{"url": srv.URL, "method": "GET"}, nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	m, _ := out.Data["out"].(map[string]any)
	if m["ok"] != true || out.Data["status"] != 200 {
		t.Fatalf("risposta inattesa: %+v", out.Data)
	}
}

// Un segreto nel path o nella query non deve ricomparire negli errori.
func TestHTTPCallErroriSenzaURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	_, err := esegui(t, map[string]any{"url": srv.URL + "/hook/T0KEN-SEGRETO?k=SEGRETO", "fail_on_error_status": true}, nil)
	if err == nil || strings.Contains(err.Error(), "SEGRETO") || !strings.Contains(err.Error(), "403") {
		t.Fatalf("errore di status inatteso: %v", err)
	}

	_, err = esegui(t, map[string]any{"url": "http://127.0.0.1:1/hook/T0KEN-SEGRETO"}, nil)
	if err == nil || strings.Contains(err.Error(), "SEGRETO") {
		t.Fatalf("errore di connessione con la URL: %v", err)
	}
}

func TestHTTPCallRifiutaMetadata(t *testing.T) {
	_, err := esegui(t, map[string]any{"url": "http://169.254.169.254/latest/meta-data/", "method": "GET"}, nil)
	if !errors.Is(err, netguard.ErrBloccato) {
		t.Fatalf("atteso blocco netguard, ottenuto %v", err)
	}
}

func TestHTTPCallRedirectVersoMetadata(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/", http.StatusFound)
	}))
	defer srv.Close()
	_, err := esegui(t, map[string]any{"url": srv.URL, "method": "GET"}, nil)
	if !errors.Is(err, netguard.ErrBloccato) {
		t.Fatalf("redirect verso i metadata non bloccato: %v", err)
	}
}

func TestHTTPCallRispostaTroppoGrande(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blocco := make([]byte, 64<<10)
		for i := 0; i <= maxRisposta/len(blocco); i++ {
			if _, err := w.Write(blocco); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	_, err := esegui(t, map[string]any{"url": srv.URL, "method": "GET"}, nil)
	if err == nil || !strings.Contains(err.Error(), "oltre il limite") {
		t.Fatalf("atteso errore di dimensione, ottenuto %v", err)
	}
}
