package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/eol"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestSitoIrraggiungibileNessunFinding(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	u := srv.URL
	srv.Close()
	out := esegui(t, `{"url":"`+u+`/","timeout_ms":3000}`, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("senza risposta l'uscita findings non deve esserci")
	}
	if out.Data["result"].(map[string]any)["error"] == nil {
		t.Error("manca l'errore nel result")
	}
}

func TestEOLNonVerificataNonEmetteFindings(t *testing.T) {
	fissaOra(t)
	eol.Azzera()
	t.Cleanup(eol.Azzera)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer api.Close()
	t.Setenv(eol.EnvURL, api.URL)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><head><meta name="generator" content="Ghost 4.1"></head></html>`)
	}))
	defer srv.Close()
	out := esegui(t, `{"url":"`+srv.URL+`","favicon":false}`, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("con la verifica EOL fallita (Ghost non e' nella tabella embedded) i findings non vanno emessi")
	}
	if out.Data["result"].(map[string]any)["incomplete"] == nil {
		t.Error("manca il motivo in result")
	}
}

func TestEOLDisattivata(t *testing.T) {
	srv := sitoWordPress(t)
	out := esegui(t, `{"url":"`+srv.URL+`","eol":false,"favicon":false,"max_scripts":0}`, nil)
	for k := range finding(t, out) {
		if strings.HasPrefix(k, "eol-software|") {
			t.Errorf("eol-software con eol false: %s", k)
		}
	}
}

func TestConfidenzaMinima(t *testing.T) {
	srv := sitoWordPress(t)
	out := esegui(t, `{"url":"`+srv.URL+`","min_confidence":80,"eol_offline":true,"max_scripts":0}`, nil)
	fs := finding(t, out)
	if fs["web-technology|nginx"] == nil {
		t.Error("nginx da header deve restare")
	}
	if fs["web-technology|bootstrap"] != nil {
		t.Error("bootstrap dal solo nome dello script non supera 80")
	}
}

func TestRedirectFuoriHostNonSeguito(t *testing.T) {
	altro := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("seguito un redirect verso un altro host")
	}))
	defer altro.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.41 (Ubuntu)")
		http.Redirect(w, r, strings.Replace(altro.URL, "127.0.0.1", "localhost", 1)+"/", http.StatusFound)
	}))
	defer srv.Close()
	out := esegui(t, `{"url":"`+srv.URL+`","favicon":false,"eol":false}`, nil)
	fs := finding(t, out)
	if f := fs["web-technology|apache-http-server"]; f == nil || f["evidence"].(map[string]any)["version"] != "2.4.41" {
		t.Errorf("apache = %v", f)
	}
}

func TestFaviconHTMLIgnorata(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html>tutto e' html</html>")
	}))
	defer srv.Close()
	out := esegui(t, `{"url":"`+srv.URL+`","eol":false}`, nil)
	if len(out.Data["favicons"].([]any)) != 0 {
		t.Errorf("una pagina HTML non e' una favicon: %v", out.Data["favicons"])
	}
}

func TestConfigNonValida(t *testing.T) {
	for _, c := range []string{
		`{"url":"https://x.example","max_scripts":11}`,
		`{"url":"https://x.example","eol_ttl_hours":200}`,
		`{"url":"https://x.example","min_confidence":101}`,
		`{"url":"https://x.example","timeout_ms":500000}`,
		`{"url":"file:///etc/passwd"}`,
		`{"url":"https://x.example","boh":true}`,
		`{}`,
	} {
		if _, err := (webfingerprint{}).Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(c)}); err == nil {
			t.Errorf("config %s accettata", c)
		}
	}
}

func TestAnnullamento(t *testing.T) {
	srv := sitoWordPress(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (webfingerprint{}).Execute(ctx, plugincontract.Input{Config: json.RawMessage(`{"url":"` + srv.URL + `"}`)}); err == nil {
		t.Fatal("atteso un errore con il contesto annullato")
	}
}

func TestURLDaWebCrawl(t *testing.T) {
	srv := sitoWordPress(t)
	out := esegui(t, `{"eol":false,"favicon":false}`, map[string]any{"url": srv.URL + "/pagina?token=x"})
	if r := out.Data["result"].(map[string]any); r["url"] != srv.URL+"/pagina" {
		t.Errorf("url = %v (la query va tolta)", r["url"])
	}
}

func TestEsempiDelManifest(t *testing.T) {
	manifestcheck.Esempi(t, webfingerprint{}.Manifest(), func(cfg config) error {
		_, err := valida(cfg)
		return err
	})
}
