package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestVisitaSito(t *testing.T) {
	srv, _ := sito(t, "User-agent: *\nDisallow: /admin\nAllow: /pubblico\nSitemap: /sitemap.xml\n", 200)
	out := esegui(t, `{"url":"`+srv.URL+`/","per_template":3,"delay_ms":0}`, nil)

	pagine := urlPagine(out)
	for _, atteso := range []string{"/", "/about", "/dal-sitemap", "/pubblico", "/prodotti/1", "/prodotti/3"} {
		if _, ok := pagine[atteso]; !ok {
			t.Errorf("pagina %s non visitata: %v", atteso, keys(pagine))
		}
	}
	for _, vietata := range []string{"/logout", "/admin/pannello", "/prodotti/4", "/img/logo.png", "/vecchia"} {
		if _, ok := pagine[vietata]; ok && vietata != "/vecchia" {
			t.Errorf("pagina %s visitata", vietata)
		}
	}
	if pagine["/"]["title"] != "Home del sito" {
		t.Errorf("titolo = %q", pagine["/"]["title"])
	}
	if pagine["/prodotti/1"]["template"] != "/prodotti/{id}" {
		t.Errorf("modello = %v", pagine["/prodotti/1"]["template"])
	}

	script := out.Data["scripts"].([]any)
	attesi := map[string]bool{srv.URL + "/static/app.js": false, "https://cdn.example.com/lib.js": false, srv.URL + "/static/mod.js": false}
	for _, s := range script {
		if _, ok := attesi[s.(string)]; ok {
			attesi[s.(string)] = true
		}
	}
	for s, visto := range attesi {
		if !visto {
			t.Errorf("script %s mancante: %v", s, script)
		}
	}

	forms := out.Data["forms"].([]any)
	if len(forms) != 2 {
		t.Fatalf("form = %v", forms)
	}
	login := forms[0].(map[string]any)
	if login["login"] != true || login["method"] != "POST" || login["action"] != srv.URL+"/login" {
		t.Errorf("form di login = %v", login)
	}
	if forms[1].(map[string]any)["upload"] != true {
		t.Errorf("form di upload = %v", forms[1])
	}

	// Gli endpoint: robots, form e la query senza valori.
	ep := map[string]map[string]any{}
	for _, e := range out.Data["endpoints"].([]any) {
		em := e.(map[string]any)
		ep[em["url"].(string)] = em
	}
	if e := ep[srv.URL+"/admin"]; e == nil || e["skipped"] != "robots" {
		t.Errorf("endpoint /admin da robots = %v", e)
	}
	if e := ep[srv.URL+"/login"]; e == nil || e["method"] != "POST" || e["visited"] != false {
		t.Errorf("endpoint /login = %v", e)
	}
	if e := ep[srv.URL+"/cerca"]; e == nil || fmt.Sprint(e["params"]) != "[q token]" {
		t.Errorf("endpoint /cerca = %v", e)
	}
	if e := ep[srv.URL+"/logout"]; e == nil || e["skipped"] != "action" {
		t.Errorf("endpoint /logout = %v", e)
	}

	// Nessun valore di query o di campo nascosto in uscita.
	tutto, _ := json.Marshal(out)
	for _, segreto := range []string{"VALORE-SEGRETO-123", "CSRF-SEGRETISSIMO", "v=123"} {
		if bytes.Contains(tutto, []byte(segreto)) {
			t.Errorf("%q in uscita", segreto)
		}
	}

	if out.ItemsPort != "page" || len(out.Items) == 0 {
		t.Fatalf("items = %v (%s)", out.Items, out.ItemsPort)
	}
	visti := map[string]bool{}
	for _, it := range out.Items {
		if !strings.HasPrefix(it.(string), srv.URL) {
			t.Errorf("item fuori host: %v", it)
		}
		// /vecchia rimanda a /about: un solo giro, con la URL di arrivo.
		if visti[it.(string)] || strings.HasSuffix(it.(string), "/vecchia") {
			t.Errorf("item doppio o di redirect: %v", it)
		}
		visti[it.(string)] = true
	}
	res := out.Data["result"].(map[string]any)
	if res["external_links"].(int) == 0 {
		t.Errorf("link esterni non contati: %v", res)
	}
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Error("web-crawl non deve emettere findings")
	}
}

func TestRobots5xxSoloPartenza(t *testing.T) {
	srv, _ := sito(t, "errore", 503)
	out := esegui(t, `{"url":"`+srv.URL+`/","delay_ms":0,"sitemap":false}`, nil)
	if n := out.Data["count"].(int); n != 1 {
		t.Fatalf("pagine = %d, attesa solo la partenza: %v", n, keys(urlPagine(out)))
	}
}

func TestSenzaRobotsSiVisitaTutto(t *testing.T) {
	srv, _ := sito(t, "User-agent: *\nDisallow: /pubblico\n", 200)
	out := esegui(t, `{"url":"`+srv.URL+`/","delay_ms":0,"respect_robots":false,"max_pages":5,"iterate":false}`, nil)
	if out.Items != nil {
		t.Error("con iterate false non ci devono essere items")
	}
	if n := out.Data["count"].(int); n != 5 {
		t.Errorf("pagine = %d, attese 5 (max_pages)", n)
	}
	if res := out.Data["result"].(map[string]any); res["skipped"].(map[string]any)["max_pages"] == nil {
		t.Errorf("saltate per max_pages non contate: %v", res["skipped"])
	}
}

func TestProfonditaZero(t *testing.T) {
	srv, _ := sito(t, "", 404)
	out := esegui(t, `{"url":"`+srv.URL+`/","delay_ms":0,"max_depth":0}`, nil)
	if n := out.Data["count"].(int); n != 1 {
		t.Errorf("pagine = %d, attesa 1", n)
	}
}

func TestEsclusioniEQuery(t *testing.T) {
	srv, _ := sito(t, "", 404)
	out := esegui(t, `{"url":"`+srv.URL+`/","delay_ms":0,"exclude":["^/prodotti"],"keep_query":true,"sitemap":false}`, nil)
	pagine := urlPagine(out)
	for u := range pagine {
		if strings.HasPrefix(u, "/prodotti") {
			t.Errorf("pagina esclusa visitata: %s", u)
		}
	}
	if _, ok := pagine["/cerca?q=uno&token=VALORE-SEGRETO-123"]; !ok {
		t.Errorf("con keep_query la query resta: %v", keys(pagine))
	}
}

func TestLimiteDelServerFerma(t *testing.T) {
	var n int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			w.WriteHeader(404)
			return
		}
		if atomic.AddInt64(&n, 1) > 2 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		fmt.Fprintf(w, `<a href="/a%d">x</a><a href="/b%d">y</a>`, n, n)
	}))
	defer srv.Close()
	out := esegui(t, `{"url":"`+srv.URL+`/","delay_ms":0,"sitemap":false}`, nil)
	res := out.Data["result"].(map[string]any)
	if res["stopped"] == nil {
		t.Fatalf("la visita doveva fermarsi al 429: %v", res)
	}
	if atomic.LoadInt64(&n) > 3 {
		t.Errorf("richieste dopo il 429: %d", n)
	}
}
