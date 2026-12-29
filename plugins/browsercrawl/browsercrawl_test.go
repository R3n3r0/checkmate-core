package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

const (
	proxyToken = "token-del-proxy-0123456789abcdef"
	proxyURL   = "http://checkmate:" + proxyToken + "@127.0.0.1:43210"
)

// ---------------------------------------------------------------------------
// Confinamento e filtri, con un navigatore finto (niente browser reale).

// navFinto consegna HTML prefabbricato per ogni URL e tiene l'ordine delle
// visite. Le URL senza voce rispondono 200 senza link.
type navFinto struct {
	pagine   map[string]*reso
	visitati []string
}

func (f *navFinto) apri(_ context.Context, u string) (*reso, error) {
	f.visitati = append(f.visitati, u)
	if r, ok := f.pagine[u]; ok {
		return r, nil
	}
	return &reso{status: 200}, nil
}

func pagina(html string) *reso {
	return &reso{status: 200, html: []byte(html)}
}

// opzioniTest costruisce una opzioni valida per un crawl di prova.
func opzioniTest(t *testing.T, base string, cfg map[string]any) opzioni {
	t.Helper()
	cfg["url"] = base
	raw, _ := json.Marshal(cfg)
	c, err := leggiConfig(raw)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	o, err := valida(c)
	if err != nil {
		t.Fatalf("valida: %v", err)
	}
	if o.Base, err = NormalizzaURL(base, o.MantieniQuery); err != nil {
		t.Fatalf("base: %v", err)
	}
	return o
}

func visitato(f *navFinto, u string) bool {
	for _, v := range f.visitati {
		if v == u {
			return true
		}
	}
	return false
}

func TestConfinamentoEFiltri(t *testing.T) {
	base := "https://www.example.com/"
	home := `<html><head><title>Casa</title></head><body>
		<a href="/chi-siamo">chi siamo</a>
		<a href="/logout">esci</a>
		<a href="https://altro.example.org/x">altro sito</a>
		<a href="/prodotti/1">p1</a>
		<a href="/prodotti/2">p2</a>
		<a href="/prodotti/3">p3</a>
		<a href="http://www.example.com:8080/porta-diversa">porta</a>
		<a href="/catalogo.pdf">pdf</a>
		<form action="/cerca" method="get"><input name="q" type="text"></form>
		<form action="/login" method="post"><input name="user" type="text"><input name="pass" type="password"></form>
		</body></html>`
	f := &navFinto{pagine: map[string]*reso{"https://www.example.com/": pagina(home)}}
	o := opzioniTest(t, base, map[string]any{"per_template": 2, "delay_ms": 0})
	c := nuovoCrawler(o, f, "")
	out := c.Visita(context.Background()).output(o.Itera)

	// Stesso host (schema+host+porta): visitate.
	for _, u := range []string{"https://www.example.com/", "https://www.example.com/chi-siamo", "https://www.example.com/prodotti/1", "https://www.example.com/prodotti/2"} {
		if !visitato(f, u) {
			t.Errorf("%s doveva essere visitata; visitati=%v", u, f.visitati)
		}
	}
	// Azione, oltre il modello, host diverso, porta diversa, statico: mai.
	for _, u := range []string{
		"https://www.example.com/logout",
		"https://www.example.com/prodotti/3",
		"https://altro.example.org/x",
		"http://www.example.com:8080/porta-diversa",
		"https://www.example.com/catalogo.pdf",
	} {
		if visitato(f, u) {
			t.Errorf("%s NON doveva essere visitata", u)
		}
	}
	// Host esterni raccolti (porta diversa = host diverso, schema diverso pure).
	if !c.hostSet["altro.example.org"] || !c.hostSet["www.example.com:8080"] {
		t.Errorf("host esterni %v", c.hostEst)
	}
	// Motivi di salto registrati.
	if c.saltati[saltoAzione] == 0 || c.saltati[saltoModello] == 0 || c.saltati[saltoStatico] == 0 {
		t.Errorf("saltati %v", c.saltati)
	}
	// Form: nessuno inviato; l'action di login resta endpoint, non pagina.
	if visitato(f, "https://www.example.com/login") || visitato(f, "https://www.example.com/cerca") {
		t.Error("l'action di un form non va mai visitata")
	}
	var loginVisto bool
	for _, fm := range c.form {
		if strings.HasSuffix(fm.Action, "/login") {
			loginVisto = fm.Login
		}
	}
	if !loginVisto {
		t.Error("form di login non riconosciuto")
	}
	// Items: solo le pagine 2xx, la URL completa.
	if out.ItemsPort != portaPagina || len(out.Items) == 0 {
		t.Fatalf("items %v porta %q", out.Items, out.ItemsPort)
	}
	for _, it := range out.Items {
		if s, _ := it.(string); strings.Contains(s, "logout") || strings.Contains(s, "altro.example.org") {
			t.Errorf("item fuori perimetro: %v", it)
		}
	}
}

func TestProfonditaMassima(t *testing.T) {
	base := "https://s.example.com/"
	f := &navFinto{pagine: map[string]*reso{
		"https://s.example.com/":  pagina(`<a href="/a">a</a>`),
		"https://s.example.com/a": pagina(`<a href="/b">b</a>`),
		"https://s.example.com/b": pagina(`<a href="/c">c</a>`),
	}}
	o := opzioniTest(t, base, map[string]any{"max_depth": 1, "delay_ms": 0})
	c := nuovoCrawler(o, f, "")
	c.Visita(context.Background())
	if !visitato(f, "https://s.example.com/a") {
		t.Error("profondità 1 doveva visitare /a")
	}
	if visitato(f, "https://s.example.com/b") {
		t.Error("profondità 1 NON doveva visitare /b")
	}
	if c.saltati[saltoProfondita] == 0 {
		t.Errorf("salto profondità non registrato: %v", c.saltati)
	}
}

func TestMaxPagine(t *testing.T) {
	base := "https://m.example.com/"
	f := &navFinto{pagine: map[string]*reso{
		"https://m.example.com/": pagina(`<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a>`),
	}}
	o := opzioniTest(t, base, map[string]any{"max_pages": 2, "delay_ms": 0})
	c := nuovoCrawler(o, f, "")
	c.Visita(context.Background())
	if len(c.pagine) != 2 {
		t.Fatalf("pagine visitate %d, atteso 2", len(c.pagine))
	}
	if c.saltati[saltoLimite] == 0 {
		t.Errorf("salto max_pages non registrato: %v", c.saltati)
	}
}

func TestRobotsRispettato(t *testing.T) {
	base := "https://r.example.com/"
	f := &navFinto{pagine: map[string]*reso{
		"https://r.example.com/": pagina(`<a href="/pubblico">p</a><a href="/privato/x">x</a>`),
	}}
	o := opzioniTest(t, base, map[string]any{"delay_ms": 0})
	c := nuovoCrawler(o, f, "")
	// Niente proxy nei test: robots si imposta a mano.
	c.robots = InterpretaRobots("User-agent: *\nDisallow: /privato\n")
	c.Visita(context.Background())
	if !visitato(f, "https://r.example.com/pubblico") {
		t.Error("/pubblico doveva essere visitata")
	}
	if visitato(f, "https://r.example.com/privato/x") {
		t.Error("/privato/x vietata da robots")
	}
	if c.saltati[saltoRobots] == 0 {
		t.Errorf("salto robots non registrato: %v", c.saltati)
	}
}
