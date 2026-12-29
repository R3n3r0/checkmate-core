package main

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestInterpretaRobots(t *testing.T) {
	// Il gruppo specifico per checkmate vince su quello generico "*".
	r := InterpretaRobots("User-agent: *\nDisallow: /admin\n\nUser-agent: checkmate\nDisallow: /segreto\n")
	if r.Ammesso("/segreto") {
		t.Error("/segreto vietato per checkmate")
	}
	// Il gruppo "*" non vale piu': /admin, vietato solo lì, torna ammesso.
	if !r.Ammesso("/admin") {
		t.Error("/admin ammesso: il gruppo checkmate non lo vieta")
	}
	// robots.txt è sempre ammesso.
	if !r.Ammesso("/robots.txt") {
		t.Error("/robots.txt sempre ammesso")
	}

	gen := InterpretaRobots("User-agent: *\nDisallow: /admin\nAllow: /admin/pubblico\n")
	if gen.Ammesso("/admin/riservato") {
		t.Error("/admin/riservato vietato")
	}
	if !gen.Ammesso("/admin/pubblico") {
		t.Error("/admin/pubblico ammesso (Allow più lungo vince)")
	}
	if !gen.Ammesso("/altro") {
		t.Error("/altro non toccato da robots")
	}

	// 5xx = divieto totale.
	tutto := &regoleRobots{tutto: true}
	if tutto.Ammesso("/qualsiasi") {
		t.Error("robots tutto: niente ammesso")
	}
	var nullo *regoleRobots
	if !nullo.Ammesso("/x") {
		t.Error("robots nil: tutto ammesso")
	}
}

func TestModello(t *testing.T) {
	casi := map[string]string{
		"https://x/prodotti/12345":                           "/prodotti/{id}",
		"https://x/u/550e8400-e29b-41d4-a716-446655440000/p": "/u/{uuid}/p",
		"https://x/d/deadbeefdeadbeef00":                     "/d/{hash}",
		"https://x/t/abc123XYZ789abc123XYZ":                  "/t/{token}",
		"https://x/articolo-12345-x":                         "/articolo-{n}-x",
		"https://x/chi-siamo":                                "/chi-siamo",
	}
	for in, atteso := range casi {
		u, _ := url.Parse(in)
		if m := Modello(u, false); m != atteso {
			t.Errorf("Modello(%s) = %q, atteso %q", in, m, atteso)
		}
	}
}

func TestAzione(t *testing.T) {
	for _, u := range []string{"/logout", "/account/delete", "/user/42/remove", "/unsubscribe?t=x", "/signout"} {
		if !azione.MatchString(u + "?") {
			t.Errorf("%s doveva essere un'azione", u)
		}
	}
	for _, u := range []string{"/products", "/deleted-items-view", "/logouts-report"} {
		if azione.MatchString(u + "?") {
			t.Errorf("%s NON è un'azione", u)
		}
	}
}

func TestNormalizzaURL(t *testing.T) {
	// Credenziali e frammento via; https assunto; query solo se richiesta.
	u, err := NormalizzaURL("user:pw@www.example.com/path?a=1#frag", false)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.Host != "www.example.com" {
		t.Fatalf("normalizzata %q", u.String())
	}
	u, _ = NormalizzaURL("http://H.Example.COM/P?a=1", true)
	if u.Host != "h.example.com" || u.RawQuery != "a=1" {
		t.Fatalf("keep_query/host %q", u.String())
	}
	for _, bad := range []string{"", "ftp://x/y", "file:///etc/passwd", "javascript:alert(1)", "https://", strings.Repeat("a", maxLunghezzaURL+1)} {
		if _, err := NormalizzaURL(bad, false); err == nil {
			t.Errorf("%q: atteso errore", bad)
		}
	}
}

func TestConfigNonValide(t *testing.T) {
	casi := []map[string]any{
		{"max_pages": 501}, {"max_depth": 11}, {"per_template": 0 - 1}, {"max_requests": 2001},
		{"page_timeout_ms": 500}, {"wait_ms": -1}, {"wait_ms": 10001}, {"timeout_ms": 540001},
		{"width": 100}, {"height": 5000}, {"sconosciuto": 1}, {"exclude": []string{"("}},
	}
	for _, cs := range casi {
		b, _ := json.Marshal(cs)
		if _, err := func() (opzioni, error) {
			c, e := leggiConfig(b)
			if e != nil {
				return opzioni{}, e
			}
			return valida(c)
		}(); err == nil {
			t.Errorf("%v: atteso errore", cs)
		}
	}
	// Default sensati.
	c, _ := leggiConfig(nil)
	o, err := valida(c)
	if err != nil || o.MaxPagine != pagineDefault || o.PerModello != perModelloDefault || !o.Robots || !o.JS || !o.Itera {
		t.Fatalf("default %+v err %v", o, err)
	}
}

func TestSenzaProxy(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{"url": "https://www.example.com"})
	_, err := browsercrawl{}.Execute(context.Background(), plugincontract.Input{Config: raw})
	if err == nil || !strings.Contains(err.Error(), "proxy netguard") {
		t.Fatalf("senza proxy: %v", err)
	}
	_, err = browsercrawl{}.Execute(context.Background(), plugincontract.Input{Config: raw, Proxy: "http://u:p@10.0.0.1:3128"})
	if err == nil {
		t.Fatal("un proxy fuori dal loopback va rifiutato")
	}
}

func TestEsitoNonContieneSegreti(t *testing.T) {
	base := "https://w.example.com/"
	f := &navFinto{pagine: map[string]*reso{"https://w.example.com/": pagina(`<a href="/a">a</a>`)}}
	o := opzioniTest(t, base, map[string]any{"delay_ms": 0})
	c := nuovoCrawler(o, f, proxyURL)
	// Nei test niente rete: azzero il client robots.
	c.clientRobots = nil
	c.avvisa("errore con %s dentro", proxyToken)
	out := c.Visita(context.Background()).output(o.Itera, proxyURL, proxyToken)
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), proxyToken) {
		t.Fatal("token del proxy nell'esito")
	}
}
