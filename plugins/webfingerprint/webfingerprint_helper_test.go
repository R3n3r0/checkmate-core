package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
)

var iconaFinta = []byte("\x00\x00\x01\x00icona di prova di checkmate")

func fissaOra(t *testing.T) {
	t.Helper()
	orig := adesso
	adesso = func() time.Time { return time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { adesso = orig })
}

func sitoWordPress(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.18.0")
		w.Header().Set("X-Powered-By", "PHP/7.4.3")
		w.Header().Set("CF-Ray", "8abc-MXP")
		w.Header().Set("Content-Type", "text/html; charset=UTF-8")
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "VALORE-COOKIE-RISERVATO"})
		fmt.Fprint(w, `<html><head><meta name="generator" content="WordPress 5.8.1">
<link rel="icon" href="/static/fav.ico">
<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.6.0"></script>
<script src="https://cdn.example.net/bootstrap@4.6.0/dist/js/bootstrap.min.js"></script>
<link rel="stylesheet" href="/wp-content/themes/x/style.css">
</head><body>ciao</body></html>`)
	})
	mux.HandleFunc("/wp-includes/js/jquery/jquery.min.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */\n!function(a,b){}")
	})
	mux.HandleFunc("/static/fav.ico", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/x-icon")
		w.Write(iconaFinta)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func esegui(t *testing.T, cfg string, dati map[string]any) plugincontract.Output {
	t.Helper()
	out, err := webfingerprint{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(cfg), Data: dati})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return out
}

func finding(t *testing.T, out plugincontract.Output) map[string]map[string]any {
	t.Helper()
	grezza, ok := out.Data[plugincontract.FindingsPort]
	if !ok {
		t.Fatalf("manca l'uscita findings: %v", out.Data["result"])
	}
	// Come arriva a un nodo a valle nel runtime subprocess.
	var lista []any
	b, _ := json.Marshal(grezza)
	_ = json.Unmarshal(b, &lista)
	m := map[string]map[string]any{}
	for _, v := range lista {
		f := v.(map[string]any)
		m[f["kind"].(string)+"|"+f["key"].(string)] = f
	}
	return m
}

func chiavi(m map[string]map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
