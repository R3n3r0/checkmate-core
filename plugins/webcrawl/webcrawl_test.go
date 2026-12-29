package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestWayback(t *testing.T) {
	srv, _ := sito(t, "", 404)
	var chiesta string
	wb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chiesta = r.URL.Query().Get("url")
		u, _ := url.Parse(srv.URL)
		fmt.Fprintf(w, `[["original"],["http://%s/vecchio/listino.php?id=3"],["http://altro.example/x"]]`, u.Hostname())
	}))
	defer wb.Close()
	t.Setenv(EnvWayback, wb.URL)
	limiteWayback.Azzera()
	out := esegui(t, `{"url":"`+srv.URL+`/","delay_ms":0,"wayback":true,"max_pages":2,"sitemap":false}`, nil)
	u, _ := url.Parse(srv.URL)
	if chiesta != u.Host+"/*" {
		t.Errorf("CDX chiesto per %q", chiesta)
	}
	trovato := false
	for _, e := range out.Data["endpoints"].([]any) {
		em := e.(map[string]any)
		if em["url"] == srv.URL+"/vecchio/listino.php" {
			trovato = fmt.Sprint(em["sources"]) == "[wayback]" && fmt.Sprint(em["params"]) == "[id]"
		}
		if strings.Contains(em["url"].(string), "altro.example") {
			t.Errorf("endpoint di un altro host: %v", em)
		}
	}
	if !trovato {
		t.Errorf("URL di Wayback mancante: %v", out.Data["endpoints"])
	}
}

func TestModello(t *testing.T) {
	casi := map[string]string{
		"/prodotti/123": "/prodotti/{id}",
		"/u/550e8400-e29b-41d4-a716-446655440000/edit": "/u/{uuid}/edit",
		"/f/d41d8cd98f00b204e9800998ecf8427e":          "/f/{hash}",
		"/blog/articolo-12345":                         "/blog/articolo-{n}",
		"/t/AbCdEfGhIjKlMnOpQrSt12":                    "/t/{token}",
		"/chi-siamo":                                   "/chi-siamo",
		"/":                                            "/",
	}
	for in, atteso := range casi {
		u, _ := url.Parse("https://x.example" + in)
		if got := Modello(u, false); got != atteso {
			t.Errorf("Modello(%s) = %s, atteso %s", in, got, atteso)
		}
	}
	u, _ := url.Parse("https://x.example/p/7?b=2&a=1")
	if got := Modello(u, true); got != "/p/{id}?a&b" {
		t.Errorf("Modello con query = %s", got)
	}
}

func TestRobotsRegole(t *testing.T) {
	r := InterpretaRobots("User-agent: googlebot\nDisallow: /\n\nUser-agent: *\nDisallow: /privato\nAllow: /privato/pubblico\nDisallow: /*.php$\n")
	casi := map[string]bool{
		"/": true, "/privato": false, "/privato/x": false, "/privato/pubblico/y": true,
		"/index.php": false, "/index.php?x=1": true, "/robots.txt": true,
	}
	for p, atteso := range casi {
		if got := r.Ammesso(p); got != atteso {
			t.Errorf("Ammesso(%s) = %v, atteso %v", p, got, atteso)
		}
	}
	nostro := InterpretaRobots("User-agent: *\nDisallow: /\n\nUser-agent: checkmate\nDisallow: /lento\n")
	if !nostro.Ammesso("/pagina") || nostro.Ammesso("/lento") {
		t.Error("il gruppo checkmate deve prevalere su *")
	}
}

func TestConfigNonValida(t *testing.T) {
	casi := []string{
		`{"url":"https://x.example","max_pages":5000}`,
		`{"url":"https://x.example","max_depth":11}`,
		`{"url":"https://x.example","per_template":500}`,
		`{"url":"https://x.example","delay_ms":-1}`,
		`{"url":"https://x.example","timeout_ms":999999}`,
		`{"url":"https://x.example","exclude":["("]}`,
		`{"url":"https://x.example","wayback_limit":99999}`,
		`{"url":"ftp://x.example"}`,
		`{"url":"https://x.example","sconosciuto":1}`,
		`{}`,
	}
	for _, c := range casi {
		if _, err := (webcrawl{}).Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(c)}); err == nil {
			t.Errorf("config %s accettata", c)
		}
	}
}

func TestAnnullamento(t *testing.T) {
	srv, _ := sito(t, "", 404)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := webcrawl{}.Execute(ctx, plugincontract.Input{Config: json.RawMessage(`{"url":"` + srv.URL + `"}`)})
	if err == nil {
		t.Fatal("atteso un errore con il contesto annullato")
	}
}

func TestURLDalNodoAMonte(t *testing.T) {
	srv, _ := sito(t, "", 404)
	out := esegui(t, `{"url_path":"indirizzo","delay_ms":0,"max_pages":1}`, map[string]any{"url": map[string]any{"indirizzo": srv.URL}})
	if out.Data["count"].(int) != 1 {
		t.Errorf("count = %v", out.Data["count"])
	}
}

func TestEsempiDelManifest(t *testing.T) {
	manifestcheck.Esempi(t, webcrawl{}.Manifest(), func(cfg config) error {
		_, err := valida(cfg)
		return err
	})
}
