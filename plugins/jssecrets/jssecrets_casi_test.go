package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestRegoleSceltee(t *testing.T) {
	srv := sito(t)
	out := esegui(t, `{"url":"`+srv.URL+`","delay_ms":0,"disable_rules":["jwt"],"source_maps":false}`, nil)
	fs := perRegola(t, out)
	if fs["jwt"] != nil {
		t.Error("jwt escluso ma presente")
	}
	if fs["supabase-service-role-key"] == nil {
		t.Error("service_role va trovato anche senza la regola jwt generica")
	}
	out = esegui(t, `{"url":"`+srv.URL+`","delay_ms":0,"rules":["github-pat"],"source_maps":false}`, nil)
	if fs := perRegola(t, out); len(fs) != 1 || fs["github-pat"] == nil {
		t.Errorf("con rules solo github-pat: %v", chiaviDi(fs))
	}
}

func TestMappaIndovinataEInline(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/a.js", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "var a=1;") })
	mux.HandleFunc("/a.js.map", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"version":3,"sources":["a.ts"],"mappings":"AAAA"}`)
	})
	inline := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf(`{"version":3,"sources":["b.ts"],"sourcesContent":["const k = \"%s\";"],"mappings":"AAAA"}`, tokenGH)))
	mux.HandleFunc("/b.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "var b=2;\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,"+inline)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	out := esegui(t, `{"delay_ms":0,"guess_source_maps":true}`, map[string]any{"url": []any{srv.URL + "/a.js", srv.URL + "/b.js"}})
	fs := perRegola(t, out)
	if fs["source-map|sourcemap/a.js.map"] == nil {
		t.Errorf("mappa indovinata non segnalata: %v", chiaviDi(fs))
	}
	if fs["github-pat"] == nil {
		t.Error("segreto nella mappa inline non trovato")
	}
	for k := range fs {
		if strings.Contains(k, "b.js") {
			t.Errorf("una mappa inline non e' una source map esposta: %s", k)
		}
	}
}

func TestCercaFiltri(t *testing.T) {
	casi := map[string]string{
		`password: "changeme-changeme-123"`:       "",
		`api_key = "aaaaaaaaaaaaaaaaaaaaaaaa"`:    "",
		`apiKey: "Q2x9vLp4Rz7Tm1Ks8Wd3Fh6Jn0Bc5"`: "generic-api-key",
		`password: "this.props.userPassword1"`:    "",
		"-----BEGIN RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEA7x9vLp4Rz7Tm1Ks8Wd3Fh6Jn0Bc5Q2x9vLp4Rz7Tm1Ks8Wd3Fh6Jn0Bc5Q2x9vLp4R\\n-----END RSA PRIVATE KEY-----": "private-key",
		`const u = "https://admin:S3gr3tissima!@db.example.com/x"`: "url-credentials",
		`x = "` + "AKIA" + `2E7T5JQX6W3RZK4M"`:                     "aws-access-token",
		`x = "` + esempioAWS + `"`:                                 "",
	}
	for testo, atteso := range casi {
		got := Cerca(testo, nil)
		switch {
		case atteso == "" && len(got) > 0:
			t.Errorf("%q: atteso nessun segreto, trovato %s", testo, got[0].Regola)
		case atteso != "" && (len(got) == 0 || got[0].Regola != atteso):
			t.Errorf("%q: attesa la regola %s, trovato %v", testo, atteso, got)
		}
	}
}

func TestConfigNonValida(t *testing.T) {
	for _, c := range []string{
		`{"url":"https://x.example","max_scripts":500}`,
		`{"url":"https://x.example","max_script_kb":99999}`,
		`{"url":"https://x.example","max_total_mb":100}`,
		`{"url":"https://x.example","rules":["inventata"]}`,
		`{"url":"https://x.example","rules":["jwt"],"disable_rules":["jwt"]}`,
		`{"url":"https://x.example","cdn_allowlist":["https://cdn.example.net/"]}`,
		`{"url":"https://x.example","delay_ms":20000}`,
		`{"url":"https://x.example","timeout_ms":999999}`,
		`{"url":"gopher://x.example"}`,
		`{"url":"https://x.example","boh":1}`,
		`{}`,
	} {
		if _, err := (jssecrets{}).Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(c)}); err == nil {
			t.Errorf("config %s accettata", c)
		}
	}
}

func TestAnnullamento(t *testing.T) {
	srv := sito(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (jssecrets{}).Execute(ctx, plugincontract.Input{Config: json.RawMessage(`{"url":"` + srv.URL + `"}`)}); err == nil {
		t.Fatal("atteso un errore con il contesto annullato")
	}
}

func TestEsempiDelManifest(t *testing.T) {
	manifestcheck.Esempi(t, jssecrets{}.Manifest(), func(cfg config) error {
		_, err := valida(cfg)
		return err
	})
}
