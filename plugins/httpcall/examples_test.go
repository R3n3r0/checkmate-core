package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/examplekit"
)

func TestEsempi(t *testing.T) {
	m := httpcall{}.Manifest()
	examplekit.Verifica(t, m, func(raw json.RawMessage) error {
		var c config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		u, err := url.Parse(c.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("url %q: serve una URL https", c.URL)
		}
		switch c.Metodo {
		case "", "GET", "POST", "PUT", "PATCH", "DELETE":
		default:
			return fmt.Errorf("method %q", c.Metodo)
		}
		if c.TimeoutMs < 0 {
			return fmt.Errorf("timeout_ms negativo")
		}
		return nil
	})

	// Ogni esempio, puntato su un server di prova, fa la richiesta descritta.
	type richiesta struct {
		metodo, percorso, tipo, corpo, auth string
	}
	var vista richiesta
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		vista = richiesta{r.Method, r.URL.Path, r.Header.Get("Content-Type"), string(b), r.Header.Get("Authorization")}
		w.Write([]byte(`{"data":{"hosts":["192.0.2.10"]}}`))
	}))
	defer srv.Close()

	casi := []struct {
		in     any
		attesa richiesta
	}{
		{nil, richiesta{"GET", "/api/hosts", "", "", ""}},
		{"# Report dei finding", richiesta{"POST", "/checkmate/report", "application/json", `"# Report dei finding"`, ""}},
		{[]any{"ignorato"}, richiesta{"POST", "/api/heartbeat/vuln-scan", "application/json", `{"source":"checkmate","status":"ok"}`, ""}},
		{nil, richiesta{"GET", "/api/v2/servers", "", "", "Bearer tok-esempio-123"}},
	}
	// L'esempio con il token: la variabile c'è ed è legata all'host del
	// server di prova, che parla http.
	t.Setenv("CMDB_TOKEN", "tok-esempio-123")
	t.Setenv(EnvLegami, "CMDB_TOKEN@127.0.0.1")
	if len(casi) != len(m.Examples) {
		t.Fatalf("%d casi per %d esempi", len(casi), len(m.Examples))
	}
	for i, c := range casi {
		var cfg map[string]any
		_ = json.Unmarshal(m.Examples[i].Config, &cfg)
		u, _ := url.Parse(cfg["url"].(string))
		cfg["url"] = srv.URL + u.Path
		if _, ok := cfg["bearer_token_env"]; ok {
			cfg["allow_insecure_http"] = true
		}
		raw, _ := json.Marshal(cfg)
		dati := map[string]any{}
		if c.in != nil {
			dati["in"] = c.in
		}
		vista = richiesta{}
		if _, err := (httpcall{}).Execute(context.Background(), plugincontract.Input{Config: raw, Data: dati}); err != nil {
			t.Fatalf("%s: %v", m.Examples[i].Title, err)
		}
		if vista != c.attesa {
			t.Errorf("%s: richiesta %+v, attesa %+v", m.Examples[i].Title, vista, c.attesa)
		}
	}
}
