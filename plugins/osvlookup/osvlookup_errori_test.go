package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go-va-continous-scanner/plugins/netguard"
)

func TestOSVErrori(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	t.Setenv(EnvURLOSV, srv.URL)
	t.Setenv(netguard.EnvBloccaPrivati, "")
	_, err := esegui(t, map[string]any{"asset": "h"}, map[string]any{"packages": []any{map[string]any{"name": "a", "version": "1", "ecosystem": "npm"}}})
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("atteso errore 500: %v", err)
	}
	for nome, cfg := range map[string]map[string]any{
		"pacchetti": {"max_packages": 20000},
		"dettagli":  {"max_details": 9999},
		"timeout":   {"timeout_ms": 999999},
		"eco":       {"ecosystem": "npm; rm -rf"},
	} {
		if _, err := esegui(t, cfg, map[string]any{"packages": []any{}}); err == nil {
			t.Errorf("%s: atteso errore", nome)
		}
	}
	if _, err := esegui(t, nil, nil); err == nil {
		t.Error("senza ingresso atteso errore")
	}
	if _, err := esegui(t, nil, map[string]any{"packages": "testo"}); err == nil {
		t.Error("ingresso non lista accettato")
	}
}

func TestOSVRispostaTroppoGrande(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blocco := []byte(strings.Repeat(" ", 1<<20))
		for i := 0; i < (maxRispostaBat>>20)+2; i++ {
			w.Write(blocco)
		}
	}))
	defer srv.Close()
	t.Setenv(EnvURLOSV, srv.URL)
	t.Setenv(netguard.EnvBloccaPrivati, "")
	_, err := esegui(t, map[string]any{"asset": "h"}, map[string]any{"packages": []any{map[string]any{"name": "a", "version": "1", "ecosystem": "npm"}}})
	if err == nil || !strings.Contains(err.Error(), "MiB") {
		t.Fatalf("atteso errore di dimensione: %v", err)
	}
}
